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
let signer: AccessSigner;

export type AccessSigner = {
  kid: string;
  privateKey: CryptoKey;
  jwk: JsonWebKey & { kid: string };
};

export function base64Url(value: Uint8Array): string {
  return btoa(String.fromCharCode(...value))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "");
}

/** Generate a throwaway RSA-2048 signer and export its public JWK under `kid`. */
export async function createAccessSigner(kid = "test"): Promise<AccessSigner> {
  const key = (await crypto.subtle.generateKey(
    { ...algorithm, modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1) },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const jwk = (await crypto.subtle.exportKey("jwk", key.publicKey)) as JsonWebKey;
  return { kid, privateKey: key.privateKey, jwk: { ...jwk, kid } };
}

/** Sign an RS256 Access JWT with `by` and `claims`. */
export async function signAccessJwt(
  by: AccessSigner,
  claims: object,
  kid = by.kid,
): Promise<string> {
  const body = [{ alg: "RS256", kid }, claims]
    .map((part) => base64Url(encoder.encode(JSON.stringify(part))))
    .join(".");
  const signature = await crypto.subtle.sign(algorithm, by.privateKey, encoder.encode(body));
  return `${body}.${base64Url(new Uint8Array(signature))}`;
}

/** Mock Access JWKS fetch for `accessConfig` and return a JWT signer for its issuer and audience. */
export async function createAccessFixture(
  accessConfig: { issuer: string; audience: string },
  email = serviceEmail,
) {
  const fixtureSigner = await createAccessSigner();
  const fetchSpy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ keys: [fixtureSigner.jwk] }));
  const token = (overrides: Record<string, unknown> = {}) =>
    signAccessJwt(fixtureSigner, {
      iss: accessConfig.issuer,
      aud: accessConfig.audience,
      email,
      exp: Math.floor(Date.now() / 1000) + 60,
      ...overrides,
    });
  return { fetchSpy, token };
}

/** Migrate the test database and sign a token for the admin identity. Run it in `beforeAll`. */
export async function signInAdmin(): Promise<void> {
  await applyD1Migrations(env.REGISTRY, env.TEST_MIGRATIONS);
  signer = await createAccessSigner();
  jwt = await signAccessJwt(signer, {
    iss: access.issuer,
    aud: access.audience,
    email: serviceEmail,
    exp: Math.floor(Date.now() / 1000) + 600,
  });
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
    Response.json({ keys: [signer.jwk] }),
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
