import { applyD1Migrations, env } from "cloudflare:test";
import { vi } from "vitest";
import { admin, type SigningEnv } from "../worker/index";

const origin = "https://signing.example.test";
const access = { issuer: "https://access.example.test", audience: "signing-admin-test" };
export const serviceEmail = "signing-admin@example.test";
const bindings: SigningEnv = { REGISTRY: env.REGISTRY, ADMIN_SERVICE_EMAIL: serviceEmail };
const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
const encoder = new TextEncoder();
let jwt = "";
let publicJwk: JsonWebKey;

function base64Url(value: Uint8Array): string {
  return btoa(String.fromCharCode(...value))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

/** Migrate the test database and sign a token for the admin identity. Run it in `beforeAll`. */
export async function signInAdmin(): Promise<void> {
  await applyD1Migrations(env.REGISTRY, env.TEST_MIGRATIONS);
  const key = (await crypto.subtle.generateKey(
    { ...algorithm, modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1) },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  publicJwk = (await crypto.subtle.exportKey("jwk", key.publicKey)) as JsonWebKey;
  const claims = {
    iss: access.issuer,
    aud: access.audience,
    email: serviceEmail,
    exp: Math.floor(Date.now() / 1000) + 600,
  };
  const body = [{ alg: "RS256", kid: "test" }, claims]
    .map((part) => base64Url(encoder.encode(JSON.stringify(part))))
    .join(".");
  const signature = await crypto.subtle.sign(algorithm, key.privateKey, encoder.encode(body));
  jwt = `${body}.${base64Url(new Uint8Array(signature))}`;
}

/**
 * Call an admin route as the signed-in admin identity. A body makes it a JSON `POST`; `overrides`
 * changes parts of the request. The caller restores the `fetch` mock.
 */
export async function callAdmin(
  path: string,
  body?: unknown,
  config: SigningEnv = bindings,
  overrides: { method?: string; body?: string; headers?: Record<string, string> } = {},
): Promise<Response> {
  vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
    Response.json({ keys: [{ ...publicJwk, kid: "test" }] }),
  );
  const { headers, ...init } = overrides;
  const request = new Request(`${origin}${path}`, {
    headers: {
      "cf-access-jwt-assertion": jwt,
      "content-type": "application/json",
      origin,
      "sec-fetch-site": "same-origin",
      ...headers,
    },
    ...(body === undefined ? {} : { method: "POST", body: JSON.stringify(body) }),
    ...init,
  });
  return admin(request, { ...bindings, ...config }, new URL(request.url).pathname, access);
}
