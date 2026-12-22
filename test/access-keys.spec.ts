import { applyD1Migrations, env } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, expect, it, vi } from "vitest";
import { admin } from "../worker/index";

const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
const email = "signing-admin@example.test";
const audience = "signing-admin-test";
const encoder = new TextEncoder();
const MINUTE = 60_000;

type Signer = { kid: string; privateKey: CryptoKey; jwk: JsonWebKey & { kid: string } };
let first: Signer;
let second: Signer;
let issuer = "";
let now = 0;
let published: Signer[] = [];
let fetches: RequestInit[] = [];
let respond: (init: RequestInit) => Response | Promise<Response>;

async function signer(kid: string): Promise<Signer> {
  const pair = (await crypto.subtle.generateKey(
    { ...algorithm, modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1) },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
  return { kid, privateKey: pair.privateKey, jwk: { ...jwk, kid } };
}

beforeAll(async () => {
  await applyD1Migrations(env.REGISTRY, env.TEST_MIGRATIONS);
  first = await signer("first");
  second = await signer("second");
});

let run = 0;
beforeEach(() => {
  // The Worker keeps keys per issuer between requests, so each test starts with a new one.
  run += 1;
  issuer = `https://access-${run}.example.test`;
  now = Date.now();
  published = [first];
  fetches = [];
  respond = () => Response.json({ keys: published.map(({ jwk }) => jwk) });
  vi.spyOn(Date, "now").mockImplementation(() => now);
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    expect(input).toBe(`${issuer}/cdn-cgi/access/certs`);
    fetches.push(init as RequestInit);
    return respond(init as RequestInit);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function base64Url(value: Uint8Array): string {
  return btoa(String.fromCharCode(...value))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

/** The status of an admin read with a token from `by`, valid unless `claims` or `kid` change it. */
async function read(by: Signer, claims: object = {}, kid = by.kid): Promise<number> {
  const body = [
    { alg: "RS256", kid },
    { iss: issuer, aud: audience, email, exp: Math.floor(now / 1000) + 600, ...claims },
  ]
    .map((part) => base64Url(encoder.encode(JSON.stringify(part))))
    .join(".");
  const signature = await crypto.subtle.sign(algorithm, by.privateKey, encoder.encode(body));
  const reply = await admin(
    new Request("https://signing.example.test/admin/api/customers", {
      headers: {
        "cf-access-jwt-assertion": `${body}.${base64Url(new Uint8Array(signature))}`,
      },
    }),
    { REGISTRY: env.REGISTRY, ADMIN_SERVICE_EMAIL: email },
    "/admin/api/customers",
    { issuer, audience },
  );
  return reply.status;
}

it("reuses imported keys for a bounded time", async () => {
  expect(await read(first)).toBe(200);
  now += 4 * MINUTE;
  expect(await read(first)).toBe(200);
  expect(fetches).toHaveLength(1);

  // The issuer withdraws the key. The next read of the set stops accepting it.
  published = [second];
  now += MINUTE;
  expect(await read(first)).toBe(401);
  expect(await read(second)).toBe(200);
});

it("accepts a new key at once after a rotation, reading past the shared cache", async () => {
  expect(await read(first)).toBe(200);
  published = [first, second];
  expect(await read(second)).toBe(200);
  expect(fetches).toHaveLength(2);
  expect(fetches[1]?.cache).toBe("no-store");
  // Both keys now come from the isolate.
  expect(await read(first)).toBe(200);
  expect(await read(second)).toBe(200);
  expect(fetches).toHaveLength(2);
});

it("keeps a refreshed set when an older read of the keys finishes later", async () => {
  // The first request's read hangs, and in the end brings the set from before the rotation.
  let release = (_reply: Response) => {};
  const held = new Promise<Response>((resolve) => {
    release = resolve;
  });
  let start = () => {};
  const started = new Promise<void>((resolve) => {
    start = resolve;
  });
  respond = () => {
    start();
    return held;
  };
  const slow = read(second);
  await started;

  // Meanwhile another request gets the old set from the shared cache, then the new one.
  respond = (init) =>
    Response.json({ keys: init.cache === "no-store" ? [first.jwk, second.jwk] : [first.jwk] });
  expect(await read(second)).toBe(200);

  release(Response.json({ keys: [first.jwk] }));
  const late = await slow;
  // The new key still works, for later requests and for the one whose read was late.
  expect(await read(second)).toBe(200);
  expect(late).toBe(200);
  expect(fetches).toHaveLength(3);
});

it("reads the keys once more for unknown key ids, then not again until the cooldown ends", async () => {
  expect(await read(first)).toBe(200);
  for (const kid of ["unknown-1", "unknown-2", "unknown-3"])
    expect(await read(first, {}, kid)).toBe(401);
  expect(fetches).toHaveLength(2);
  // A known key still works during the cooldown.
  expect(await read(first)).toBe(200);
  expect(fetches).toHaveLength(2);

  now += MINUTE;
  published = [first, second];
  expect(await read(second)).toBe(200);
  expect(fetches).toHaveLength(3);
});

it("refuses an expired or foreign token without fetching any key", async () => {
  for (const claims of [
    { exp: Math.floor(now / 1000) - 1 },
    { iss: "https://other.example.test" },
    { aud: "other" },
    { email: "other@example.test" },
  ])
    expect(await read(first, claims)).toBe(401);
  expect(fetches).toHaveLength(0);
});

it("refuses a signature from another key under a known key id", async () => {
  expect(await read(second, {}, "first")).toBe(401);
  expect(await read(first)).toBe(200);
});

it("refuses while the keys cannot be read, and recovers with the next request", async () => {
  respond = () => new Response("unavailable", { status: 503 });
  expect(await read(first)).toBe(401);
  respond = () => new Response("not json");
  expect(await read(first)).toBe(401);
  respond = () => Response.json({ keys: [{ kty: "RSA", kid: "broken" }, first.jwk] });
  expect(await read(first)).toBe(200);
});

it("keeps the keys in hand when the extra read fails", async () => {
  expect(await read(first)).toBe(200);
  respond = () => new Response("unavailable", { status: 503 });
  expect(await read(second)).toBe(401);
  expect(await read(first)).toBe(200);
  expect(fetches).toHaveLength(2);
});
