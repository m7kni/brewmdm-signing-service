import { env } from "cloudflare:test";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { backupRegistry } from "../worker/index";
import { callAdmin, signInAdmin } from "./admin-session";

// Several export batches of audits, three listing pages of customers and exactly one of credentials.
const CUSTOMERS = 205;
const CREDENTIALS = 100;
const AUDITS = 1201;

type Listing = { items: Record<string, unknown>[]; next_cursor: string | null };

beforeAll(async () => {
  await signInAdmin();
  const count = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)";
  await env.REGISTRY.batch([
    env.REGISTRY.prepare(
      `INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) ${count} SELECT 'customer-' || i, 'Enterprise ' || i || '.', 'Ada Example', 'ada@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z' FROM n`,
    ).bind(CUSTOMERS),
    env.REGISTRY.prepare(
      `INSERT INTO signing_credentials (id, customer_id, credential_digest) ${count} SELECT 'credential-' || i, 'customer-' || i, 'digest-' || i FROM n`,
    ).bind(CREDENTIALS),
    env.REGISTRY.prepare(
      `INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) ${count} SELECT 'audit-' || i, 'customer-1', 'credential-1', 'Enterprise 1.', 'Ada Example', 'ada@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', 'request', 'signed', 'chain', 'test', '2026-01-02T00:00:00.000Z' FROM n`,
    ).bind(AUDITS),
  ]);
});

afterEach(() => {
  vi.restoreAllMocks();
});

/** `prefix-1` to `prefix-count`, in the order they were inserted. */
function ids(prefix: string, count: number): string[] {
  return Array.from({ length: count }, (_, index) => `${prefix}-${index + 1}`);
}

async function listing(path: string): Promise<Listing> {
  const reply = await callAdmin(path);
  expect(reply.status).toBe(200);
  return reply.json<Listing>();
}

/** A database that records the size of each result it returns. */
function recorded(): { database: D1Database; sizes: number[] } {
  const sizes: number[] = [];
  const wrap = (statement: D1PreparedStatement): D1PreparedStatement =>
    new Proxy(statement, {
      get(target, property) {
        if (property === "bind") return (...values: unknown[]) => wrap(target.bind(...values));
        if (property === "all")
          return async () => {
            const result = await target.all();
            sizes.push(result.results.length);
            return result;
          };
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      },
    });
  const database = new Proxy(env.REGISTRY, {
    get(target, property) {
      if (property === "prepare") return (query: string) => wrap(target.prepare(query));
      if (property === "batch")
        return async (statements: D1PreparedStatement[]) => {
          const results = await target.batch(statements);
          sizes.push(...results.map((result) => result.results.length));
          return results;
        };
      const value = Reflect.get(target, property);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  return { database, sizes };
}

it("pages through a listing newest first, and a record added meanwhile moves nothing", async () => {
  const first = await listing("/admin/api/customers");
  expect(first.items).toHaveLength(100);
  expect(first.items[0]).toMatchObject({ id: "customer-205", enterprise_name: "Enterprise 205." });

  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) VALUES ('late', 'Late Ltd', 'Ada Example', 'ada@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z')",
  ).run();
  try {
    const second = await listing(`/admin/api/customers?cursor=${first.next_cursor}`);
    const third = await listing(`/admin/api/customers?cursor=${second.next_cursor}`);
    expect(second.items).toHaveLength(100);
    expect(third.items).toHaveLength(5);
    expect(third.next_cursor).toBeNull();
    expect([first, second, third].flatMap(({ items }) => items.map(({ id }) => id))).toEqual(
      ids("customer", CUSTOMERS).reverse(),
    );
  } finally {
    await env.REGISTRY.prepare("DELETE FROM verified_customers WHERE id = 'late'").run();
  }
});

it("ends a listing that fills its last page exactly, and never lists a digest", async () => {
  const page = await listing("/admin/api/credentials");
  expect(page.items).toHaveLength(CREDENTIALS);
  expect(page.next_cursor).toBeNull();
  expect(JSON.stringify(page)).not.toContain("digest");
  expect((await listing("/admin/api/audits")).items[0]).toMatchObject({ id: "audit-1201" });
});

it("refuses a cursor it did not issue", async () => {
  for (const cursor of ["", "0", "-1", "1.5", "1 OR 1", "9".repeat(20)]) {
    const query = encodeURIComponent(cursor);
    expect((await callAdmin(`/admin/api/audits?cursor=${query}`)).status).toBe(400);
    expect((await callAdmin(`/admin?audits=${query}`)).status).toBe(400);
  }
});

it("pages one table of the admin page and leaves the others where they are", async () => {
  const enterprises = (html: string) => [...html.matchAll(/<th scope="row">Enterprise (\d+)\.</g)];
  const olderPath = (html: string) =>
    /data-path="([^"]+)">Show older customers</.exec(html)?.[1]?.replaceAll("&amp;", "&");
  const first = await (await callAdmin("/admin?audits=500")).text();
  expect(enterprises(first)).toHaveLength(100);
  expect(first).toContain("Show newest audits");
  expect(first).not.toContain("Show newest customers");
  expect(first).not.toContain("Show older credentials");

  const path = olderPath(first);
  expect(path).toContain("audits=500");
  const second = await (await callAdmin(path as string)).text();
  expect(enterprises(second)[0]?.[1]).toBe("105");
  expect(second).toContain("Show newest customers");
  const third = await (await callAdmin(olderPath(second) as string)).text();
  expect(enterprises(third)).toHaveLength(5);
  expect(olderPath(third)).toBeUndefined();
});

it("exports every record, newest first, in bounded reads", async () => {
  const { database, sizes } = recorded();
  const reply = await callAdmin("/admin/api/export", undefined, { REGISTRY: database });
  expect(reply.status).toBe(200);
  const body = await reply.json<Record<"customers" | "credentials" | "audits", { id: string }[]>>();
  expect(body.customers.map(({ id }) => id)).toEqual(ids("customer", CUSTOMERS).reverse());
  expect(body.credentials.map(({ id }) => id)).toEqual(ids("credential", CREDENTIALS).reverse());
  expect(body.audits.map(({ id }) => id)).toEqual(ids("audit", AUDITS).reverse());
  expect(JSON.stringify(body)).not.toMatch(/digest|page_cursor/);
  expect(Math.max(...sizes)).toBeLessThanOrEqual(500);
});

it("backs up every record, digests included, over several batches", async () => {
  if (!env.BACKUPS) throw new Error("expected BACKUPS binding in test environment");
  const { database, sizes } = recorded();
  const result = await backupRegistry(
    { REGISTRY: database, BACKUPS: env.BACKUPS },
    new Date("2026-12-07T03:00:00Z"),
  );
  expect(result.counts).toEqual({
    customers: CUSTOMERS,
    credentials: CREDENTIALS,
    audits: AUDITS,
  });
  const stored = await (await env.BACKUPS.get(result.key))?.json<{
    credentials: Record<string, unknown>[];
    audits: Record<string, unknown>[];
  }>();
  expect(stored?.audits.map(({ id }) => id)).toEqual(ids("audit", AUDITS));
  expect(stored?.credentials[0]).toEqual({
    id: "credential-1",
    customer_id: "customer-1",
    credential_digest: "digest-1",
    created_at: expect.any(String),
    revoked_at: null,
    expires_at: null,
    max_uses: null,
  });
  expect(Math.max(...sizes)).toBeLessThanOrEqual(500);
});
