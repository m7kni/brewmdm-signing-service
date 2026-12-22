import { env } from "cloudflare:test";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { handleSigningRequest } from "../worker/index";
import { callAdmin, signInAdmin } from "./admin-session";

beforeAll(signInAdmin);

afterEach(() => {
  vi.restoreAllMocks();
});

async function issue(options: object): Promise<{ id: string; credential: string }> {
  const customer = await callAdmin("/admin/api/customers", {
    enterprise_name: "Usage Ltd",
    contact_name: "Ada Example",
    contact_email: "ada@example.test",
    eligibility_category: "enterprise",
    verified_by: "fixture-verifier",
  });
  const { id } = await customer.json<{ id: string }>();
  const issued = await callAdmin(`/admin/api/customers/${id}/credentials`, options);
  expect(issued.status).toBe(201);
  return issued.json();
}

async function recordSigning(credential: string, signedAt: string): Promise<void> {
  await env.REGISTRY.prepare(
    "INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) VALUES (?, 'customer', ?, 'Usage Ltd', 'Ada Example', 'ada@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', 'request', 'signed', 'chain', 'test', ?)",
  )
    .bind(crypto.randomUUID(), credential, signedAt)
    .run();
}

/**
 * Send a malformed request with a good credential. It answers 400 only once the credential and its
 * limits have been accepted. Returns the status and the queries that ran.
 */
async function sign(bearer: string): Promise<{ status: number; queries: string[] }> {
  const queries: string[] = [];
  const database = new Proxy(env.REGISTRY, {
    get(target, property) {
      if (property === "prepare")
        return (query: string) => {
          queries.push(query);
          return target.prepare(query);
        };
      const value = Reflect.get(target, property);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const reply = await handleSigningRequest(
    new Request("https://signing.example.test/sign", {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
      body: Uint8Array.of(1, 2, 3),
    }),
    { REGISTRY: database },
  );
  return { status: reply.status, queries };
}

/** Queries that count a credential's signings without a start time, so over its whole life. */
function lifetimeCounts(queries: string[]): string[] {
  return queries.filter(
    (query) => query.includes("signing_audits") && !query.includes("signed_at >= ?"),
  );
}

const LONG_AGO = "2026-01-02T00:00:00.000Z";

it("counts lifetime uses only for a credential with a lifetime limit", async () => {
  const unlimited = await issue({});
  await recordSigning(unlimited.id, LONG_AGO);
  const free = await sign(unlimited.credential);
  expect(free.status).toBe(400);
  expect(free.queries.length).toBeGreaterThan(0);
  expect(lifetimeCounts(free.queries)).toEqual([]);

  const limited = await issue({ max_uses: 2 });
  await recordSigning(limited.id, LONG_AGO);
  const remaining = await sign(limited.credential);
  expect(remaining.status).toBe(400);
  expect(lifetimeCounts(remaining.queries)).toHaveLength(1);
  await recordSigning(limited.id, LONG_AGO);
  expect((await sign(limited.credential)).status).toBe(401);
});

it("reads no customer details to check a credential", async () => {
  const { credential } = await issue({ max_uses: 2 });
  const { queries } = await sign(credential);
  expect(queries.join("\n")).not.toMatch(/enterprise_name|contact_|verification_notes|verified_by/);
});

it("applies the rolling quota to a credential without a lifetime limit", async () => {
  const { id, credential } = await issue({});
  for (let use = 0; use < 5; use += 1) await recordSigning(id, new Date().toISOString());
  expect((await sign(credential)).status).toBe(429);
});
