import "reflect-metadata";
import worker from "../worker/index";
import {
  X509Certificate,
  X509CertificateGenerator,
  BasicConstraintsExtension,
  KeyUsagesExtension,
  KeyUsageFlags,
} from "@peculiar/x509";
import { env, SELF, applyD1Migrations } from "cloudflare:test";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { APPLE_ROOT_CA_PEM, APPLE_WWDR_G3_PEM } from "../worker/apple-chain";
import {
  admin,
  appleChainPolicy,
  backupRegistry,
  handleSigningRequest,
  signingPolicy,
  validateCertificateRequest,
  validatePublicCertificateChain,
  verifyArtifactSignature,
  type SigningEnv,
  type SigningPolicy,
} from "../worker/index";
import signingContract from "../docs/self-hosting.md?raw";
import defaultConfiguration from "../wrangler.toml?raw";

const text = new TextEncoder();
const utf8 = new TextDecoder();
const rsaAlgorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } as const;
const sha256Rsa = bytes(
  0x30,
  0x0d,
  0x06,
  0x09,
  0x2a,
  0x86,
  0x48,
  0x86,
  0xf7,
  0x0d,
  0x01,
  0x01,
  0x0b,
  0x05,
  0x00,
);

function bytes(...values: number[]): Uint8Array {
  return Uint8Array.from(values);
}

function join(...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function length(value: number): Uint8Array {
  if (value < 0x80) return bytes(value);
  const octets: number[] = [];
  for (let remaining = value; remaining > 0; remaining >>>= 8) octets.unshift(remaining & 0xff);
  return bytes(0x80 | octets.length, ...octets);
}

function tlv(tag: number, value: Uint8Array): Uint8Array {
  return join(bytes(tag), length(value.length), value);
}

function sequence(...values: Uint8Array[]): Uint8Array {
  return tlv(0x30, join(...values));
}

function bitString(value: Uint8Array): Uint8Array {
  return tlv(0x03, join(bytes(0), value));
}

function integer(value: number): Uint8Array {
  return tlv(0x02, bytes(value));
}

function pem(label: string, value: Uint8Array): string {
  const encoded = btoa(String.fromCharCode(...value));
  return `-----BEGIN ${label}-----\n${encoded.match(/.{1,64}/g)?.join("\n")}\n-----END ${label}-----`;
}

async function generatedRsa(): Promise<CryptoKeyPair> {
  const key = await crypto.subtle.generateKey(
    { ...rsaAlgorithm, modulusLength: 2048, publicExponent: bytes(1, 0, 1) },
    true,
    ["sign", "verify"],
  );
  if (!("privateKey" in key)) throw new Error("expected RSA keypair");
  return key;
}

async function exportedDer(format: "spki" | "pkcs8", key: CryptoKey): Promise<Uint8Array> {
  const value = await crypto.subtle.exportKey(format, key);
  if (!(value instanceof ArrayBuffer)) throw new Error("expected DER key");
  return new Uint8Array(value);
}

async function csr(key: CryptoKeyPair): Promise<Uint8Array> {
  const spki = await exportedDer("spki", key.publicKey);
  const info = sequence(integer(0), sequence(), spki, tlv(0xa0, bytes()));
  const signature = new Uint8Array(await crypto.subtle.sign(rsaAlgorithm, key.privateKey, info));
  return sequence(info, sha256Rsa, bitString(signature));
}

async function certificate(
  subject: string,
  subjectKey: CryptoKeyPair,
  issuer: string,
  issuerKey: CryptoKey,
  serial: number,
): Promise<Uint8Array> {
  const isCA = serial !== 3;
  const cert = await X509CertificateGenerator.create(
    {
      serialNumber: String(serial),
      subject: `CN=${subject}`,
      issuer: `CN=${issuer}`,
      notBefore: new Date(Date.now() - 24 * 60 * 60 * 1000),
      notAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000),
      publicKey: subjectKey.publicKey,
      signingKey: issuerKey,
      signingAlgorithm: rsaAlgorithm,
      extensions: [
        new BasicConstraintsExtension(isCA, isCA ? 2 : undefined, true),
        new KeyUsagesExtension(
          isCA ? KeyUsageFlags.keyCertSign : KeyUsageFlags.digitalSignature,
          true,
        ),
      ],
    },
    crypto,
  );
  return new Uint8Array(cert.rawData);
}

async function generatedChain(): Promise<{
  leaf: string;
  chain: string;
  privateKey: string;
  policy: SigningPolicy;
}> {
  const root = await generatedRsa();
  const intermediate = await generatedRsa();
  const leaf = await generatedRsa();
  const rootCert = await certificate("test root", root, "test root", root.privateKey, 1);
  const intermediateCert = await certificate(
    "test intermediate",
    intermediate,
    "test root",
    root.privateKey,
    2,
  );
  const leafCert = await certificate(
    "test vendor",
    leaf,
    "test intermediate",
    intermediate.privateKey,
    3,
  );
  return {
    leaf: pem("CERTIFICATE", leafCert),
    chain: [leafCert, intermediateCert, rootCert]
      .map((value) => pem("CERTIFICATE", value))
      .join("\n"),
    privateKey: pem("PRIVATE KEY", await exportedDer("pkcs8", leaf.privateKey)),
    policy: {
      vendorSPKI: await digestBytes(await exportedDer("spki", leaf.publicKey)),
      intermediateDER: await digestBytes(intermediateCert),
      rootDER: await digestBytes(rootCert),
      intermediatePEM: pem("CERTIFICATE", intermediateCert),
      rootPEM: pem("CERTIFICATE", rootCert),
      version: "test-generated/v1",
    },
  };
}

async function digest(value: string): Promise<string> {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", text.encode(value)))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function base64(value: Uint8Array): string {
  return btoa(String.fromCharCode(...value));
}

function artifactFields(value: string): { csr: Uint8Array; signature: Uint8Array; chain: string } {
  const xml = utf8.decode(
    Uint8Array.from(atob(value.trim()), (character) => character.charCodeAt(0)),
  );
  const field = (name: string): string | undefined =>
    new RegExp(`<key>${name}</key>\\s*<(?:data|string)>([\\s\\S]*?)</(?:data|string)>`).exec(
      xml,
    )?.[1];
  const csr = field("PushCertRequestCSR");
  const chain = field("PushCertCertificateChain");
  const signature = field("PushCertSignature");
  if (!csr || !chain || !signature) throw new Error("missing plist fields");
  return {
    csr: Uint8Array.from(atob(csr), (character) => character.charCodeAt(0)),
    signature: Uint8Array.from(atob(signature), (character) => character.charCodeAt(0)),
    chain: chain
      .replace(/&amp;/g, "&")
      .replace(/&lt;/g, "<")
      .replace(/&gt;/g, ">")
      .replace(/&quot;/g, '"')
      .replace(/&apos;/g, "'"),
  };
}

beforeAll(async () => {
  await applyD1Migrations(env.REGISTRY, env.TEST_MIGRATIONS);
});

describe("vendor signing worker", () => {
  it("answers health and does not expose unknown routes", async () => {
    await expect(SELF.fetch("https://example.com/health")).resolves.toHaveProperty("status", 200);
    await expect(SELF.fetch("https://example.com/nope")).resolves.toHaveProperty("status", 404);
  });

  it("has no vendor key in the test environment", () => {
    expect(env.MDM_VENDOR_PRIVATE_KEY_PEM).toBeUndefined();
  });

  it("holds the Apple certificates its pins describe and validates only an ordered three-certificate chain", async () => {
    expect(await digestBytes(certificateDer(APPLE_WWDR_G3_PEM))).toBe(
      appleChainPolicy.intermediateDER,
    );
    expect(await digestBytes(certificateDer(APPLE_ROOT_CA_PEM))).toBe(appleChainPolicy.rootDER);
    expect(appleChainPolicy.intermediatePEM.trim()).toBe(APPLE_WWDR_G3_PEM.trim());
    expect(appleChainPolicy.rootPEM.trim()).toBe(APPLE_ROOT_CA_PEM.trim());
    // No vendor certificate ships with this repository, so the link a real leaf would prove is
    // checked one level up: the source-held intermediate carries the source-held root's signature.
    const intermediate = new X509Certificate(certificateDer(APPLE_WWDR_G3_PEM));
    const root = new X509Certificate(certificateDer(APPLE_ROOT_CA_PEM));
    expect(await intermediate.verify({ publicKey: root, signatureOnly: true }, crypto)).toBe(true);
    const generated = await generatedChain();
    await expect(validatePublicCertificateChain(generated.chain)).resolves.toBeUndefined();
    const reversed = [generated.policy.rootPEM, generated.policy.intermediatePEM, generated.leaf];
    await expect(validatePublicCertificateChain(reversed.join("\n"))).rejects.toThrow();
  });

  it("signs a generated CSR only with an active credential and commits its immutable audit in D1", async () => {
    const { leaf, privateKey, policy } = await generatedChain();
    const credentialID = crypto.randomUUID();
    const bearer = `bmv1.${credentialID}.${base64(crypto.getRandomValues(new Uint8Array(32)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "")}`;
    const customerID = crypto.randomUUID();
    await env.REGISTRY.prepare(
      "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(
        customerID,
        "Example Ltd",
        "Ada Example",
        "ada@example.test",
        "fixture-verifier",
        new Date().toISOString(),
      )
      .run();
    await env.REGISTRY.prepare(
      "INSERT INTO signing_credentials (id, customer_id, credential_digest) VALUES (?, ?, ?)",
    )
      .bind(credentialID, customerID, await digest(bearer))
      .run();
    const requestCsr = await csr(await generatedRsa());
    const signingEnv: SigningEnv = {
      REGISTRY: env.REGISTRY,
      MDM_VENDOR_CERT_PEM: `${leaf.replace(/\n/g, "\r\n")}\r\n`,
      MDM_VENDOR_PRIVATE_KEY_PEM: privateKey,
    };
    const signed = await handleSigningRequest(
      new Request("https://signing.example.test/sign", {
        method: "POST",
        headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
        body: requestCsr,
      }),
      signingEnv,
      policy,
    );
    expect(signed.status).toBe(200);
    const signedArtifact = await signed.text();
    const fields = artifactFields(signedArtifact);
    expect(fields.csr).toEqual(requestCsr);
    expect(await validateCertificateRequest(fields.csr)).toBeDefined();
    expect(await verifyArtifactSignature(fields.csr, fields.signature, fields.chain)).toBe(true);
    const modified = fields.csr.slice();
    modified[0] = (modified[0] as number) ^ 1;
    expect(await verifyArtifactSignature(modified, fields.signature, fields.chain)).toBe(false);
    const audits = await env.REGISTRY.prepare(
      "SELECT * FROM signing_audits WHERE credential_id = ?",
    )
      .bind(credentialID)
      .all();
    expect(audits.results).toHaveLength(1);
    expect((audits.results[0] as { artifact_sha256: string }).artifact_sha256).toBe(
      await digest(signedArtifact),
    );
    expect((audits.results[0] as { chain_fingerprint: string }).chain_fingerprint).toBe(
      await digest(fields.chain),
    );
    expect((audits.results[0] as { chain_version: string }).chain_version).toBe(
      "test-generated/v1",
    );
    await env.REGISTRY.prepare("UPDATE verified_customers SET revoked_at = ? WHERE id = ?")
      .bind(new Date().toISOString(), customerID)
      .run();
    const refused = await handleSigningRequest(
      new Request("https://signing.example.test/sign", {
        method: "POST",
        headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
        body: requestCsr,
      }),
      signingEnv,
      policy,
    );
    expect(refused.status).toBe(401);
    await expect(
      env.REGISTRY.prepare("UPDATE signing_audits SET signed_at = ? WHERE credential_id = ?")
        .bind(new Date().toISOString(), credentialID)
        .run(),
    ).rejects.toThrow("signing audits are immutable");
  });

  it("refuses unknown credentials and malformed certificate requests before signing", async () => {
    const unknown = `bmv1.${crypto.randomUUID()}.${base64(
      crypto.getRandomValues(new Uint8Array(32)),
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "")}`;
    const response = await SELF.fetch("https://example.com/sign", {
      method: "POST",
      headers: { authorization: `Bearer ${unknown}`, "content-type": "application/pkcs10" },
      body: bytes(1, 2, 3),
    });
    expect(response.status).toBe(401);
  });

  it("rejects malformed DER lengths and child boundaries", async () => {
    await expect(validateCertificateRequest(bytes(0x30, 0x84, 0x80, 0, 0, 0))).rejects.toThrow(
      "truncated DER value",
    );
    await expect(
      validateCertificateRequest(bytes(0x30, 0x05, 0x30, 0x05, 0, 0, 0, 0, 0)),
    ).rejects.toThrow("invalid DER child boundary");
  });
});

function certificateDer(certificatePem: string): Uint8Array {
  const body = certificatePem
    .split("\n")
    .filter((line) => !line.includes("-----"))
    .join("");
  return Uint8Array.from(atob(body), (character) => character.charCodeAt(0));
}

async function digestBytes(value: Uint8Array): Promise<string> {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", value))]
    .map((v) => v.toString(16).padStart(2, "0"))
    .join("");
}

it("refuses signed malformed request-info and weak RSA requests", async () => {
  const key = await generatedRsa();
  const spki = await exportedDer("spki", key.publicKey);
  for (const info of [
    sequence(integer(1), sequence(), spki, tlv(0xa0, bytes())),
    sequence(integer(0), sequence(), spki),
    sequence(integer(0), sequence(), spki, tlv(0xa1, bytes())),
    sequence(integer(0), sequence(), spki, tlv(0xa0, bytes()), integer(0)),
  ]) {
    const signature = new Uint8Array(await crypto.subtle.sign(rsaAlgorithm, key.privateKey, info));
    await expect(
      validateCertificateRequest(sequence(info, sha256Rsa, bitString(signature))),
    ).rejects.toThrow();
  }
  const weak = (await crypto.subtle.generateKey(
    { ...rsaAlgorithm, modulusLength: 1024, publicExponent: bytes(1, 0, 1) },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  await expect(validateCertificateRequest(await csr(weak))).rejects.toThrow(
    "unsupported CSR RSA policy",
  );
});

it("validates the admin JWT, requires the exact identity and guards mutations", async () => {
  const serviceEmail = "signing-admin@example.test";
  const otherEmail = "different-service@example.test";
  const origin = "https://signing.example.test";
  // An issuer of its own: the Worker keeps each issuer's keys between requests.
  const access = {
    issuer: "https://access-identity.example.test",
    audience: "signing-admin-test",
  };
  const registry = { REGISTRY: env.REGISTRY };
  const bindings = { ...registry, ADMIN_SERVICE_EMAIL: serviceEmail };
  const run = (request: Request, config: SigningEnv) =>
    admin(request, config, new URL(request.url).pathname, access);
  const key = await generatedRsa();
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey);
  const fetchSpy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ keys: [{ ...jwk, kid: "test" }] }));
  const encode = (value: Uint8Array) =>
    base64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const claims = {
    iss: access.issuer,
    aud: access.audience,
    email: serviceEmail,
    exp: Math.floor(Date.now() / 1000) + 60,
  };
  const token = async (overrides: Record<string, unknown> = {}) => {
    const body =
      encode(text.encode(JSON.stringify({ alg: "RS256", kid: "test" }))) +
      "." +
      encode(text.encode(JSON.stringify({ ...claims, ...overrides })));
    return (
      body +
      "." +
      encode(
        new Uint8Array(await crypto.subtle.sign(rsaAlgorithm, key.privateKey, text.encode(body))),
      )
    );
  };
  try {
    const valid = await token();
    const get = (jwt: string, config: SigningEnv = bindings) =>
      run(
        new Request(`${origin}/admin/api/customers`, {
          headers: { "cf-access-jwt-assertion": jwt },
        }),
        config,
      );
    expect((await get(valid)).status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledWith(
      `${access.issuer}/cdn-cgi/access/certs`,
      expect.objectContaining({
        cf: { cacheTtl: 300, cacheEverything: true },
        signal: expect.any(AbortSignal),
      }),
    );
    for (const overrides of [
      { iss: "https://other.example.test" },
      { aud: "wrong" },
      { email: otherEmail },
      { email: serviceEmail.toUpperCase() },
      { exp: 0 },
    ])
      expect((await get(await token(overrides))).status).toBe(401);
    const parts = valid.split(".");
    parts[2] = encode(new Uint8Array(256));
    expect((await get(parts.join("."))).status).toBe(401);

    expect((await get(valid, registry)).status).toBe(401);
    expect((await get(await token({ email: undefined }), registry)).status).toBe(401);
    expect((await get(valid, { ...registry, ADMIN_SERVICE_EMAIL: otherEmail })).status).toBe(401);
    for (const malformed of ["", ` ${serviceEmail}`, "*@example.test", `${serviceEmail},other`]) {
      expect(
        (
          await get(await token({ email: malformed }), {
            ...registry,
            ADMIN_SERVICE_EMAIL: malformed,
          })
        ).status,
      ).toBe(401);
    }
    const mutate = async (requestOrigin: string) =>
      run(
        new Request(`${origin}/admin/api/customers`, {
          method: "POST",
          headers: {
            "cf-access-jwt-assertion": valid,
            "content-type": "application/json",
            origin: requestOrigin,
            "sec-fetch-site": "same-origin",
          },
          body: JSON.stringify({
            enterprise_name: "Test",
            contact_name: "Test",
            contact_email: "test@example.test",
            eligibility_category: "enterprise",
            verified_by: "Test verification",
          }),
        }),
        bindings,
      );
    expect((await mutate("https://other.example.test")).status).toBe(403);
    const created = await mutate(origin);
    expect(created.status).toBe(201);
    const customer = await created.json<{ id: string }>();
    const issue = new Request(`${origin}/admin/api/customers/${customer.id}/credentials`, {
      method: "POST",
      headers: {
        "cf-access-jwt-assertion": await token({ email: otherEmail }),
        origin,
        "sec-fetch-site": "same-origin",
      },
    });
    expect((await run(issue, bindings)).status).toBe(401);

    fetchSpy.mockClear();
    expect(
      (
        await worker.fetch(
          new Request(`${origin}/admin`, { headers: { "cf-access-jwt-assertion": valid } }),
          registry,
        )
      ).status,
    ).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  } finally {
    fetchSpy.mockRestore();
  }
});

function auditHook(database: D1Database, before: () => Promise<void>): D1Database {
  return new Proxy(database, {
    get(target, property) {
      if (property !== "prepare") {
        const value = Reflect.get(target, property);
        return typeof value === "function" ? value.bind(target) : value;
      }
      return (query: string) => {
        const statement = target.prepare(query);
        if (!query.startsWith("INSERT INTO signing_audits")) return statement;
        const wrap = (statement: D1PreparedStatement): D1PreparedStatement =>
          new Proxy(statement, {
            get(target, property) {
              if (property === "bind")
                return (...values: unknown[]) => wrap(target.bind(...values));
              if (property === "run")
                return async () => {
                  await before();
                  return target.run();
                };
              const value = Reflect.get(target, property);
              return typeof value === "function" ? value.bind(target) : value;
            },
          });
        return wrap(statement);
      };
    },
  });
}

it("refuses wrong production chain, audit failure and revocation at the final D1 insert", async () => {
  const generated = await generatedChain();
  const id = crypto.randomUUID(),
    customer = crypto.randomUUID();
  const bearer = `bmv1.${id}.${base64(crypto.getRandomValues(new Uint8Array(32)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")}`;
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id,enterprise_name,contact_name,contact_email,verified_by,verified_at) VALUES (?,?,?,?,?,?)",
  )
    .bind(customer, "Test", "Test", "test@example.test", "Test", new Date().toISOString())
    .run();
  await env.REGISTRY.prepare(
    "INSERT INTO signing_credentials(id,customer_id,credential_digest) VALUES(?,?,?)",
  )
    .bind(id, customer, await digest(bearer))
    .run();
  const body = await csr(await generatedRsa());
  const request = () =>
    new Request("https://signing.example.test/sign", {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
      body,
    });
  const config: SigningEnv = {
    REGISTRY: env.REGISTRY,
    MDM_VENDOR_PRIVATE_KEY_PEM: generated.privateKey,
    MDM_VENDOR_CERT_PEM: generated.leaf,
  };
  // A leaf that does not chain to Apple's certificates is refused even when its own pin is configured.
  const pinned = { ...config, MDM_VENDOR_SPKI_SHA256: generated.policy.vendorSPKI };
  expect((await handleSigningRequest(request(), pinned)).status).toBe(503);
  const failing = {
    ...config,
    REGISTRY: auditHook(env.REGISTRY, async () => {
      throw new Error("test audit unavailable");
    }),
  };
  expect((await handleSigningRequest(request(), failing, generated.policy)).status).toBe(503);
  const revoking = {
    ...config,
    REGISTRY: auditHook(env.REGISTRY, async () => {
      await env.REGISTRY.prepare("UPDATE signing_credentials SET revoked_at=? WHERE id=?")
        .bind(new Date().toISOString(), id)
        .run();
    }),
  };
  expect((await handleSigningRequest(request(), revoking, generated.policy)).status).toBe(401);
  const count = await env.REGISTRY.prepare(
    "SELECT count(*) AS count FROM signing_audits WHERE credential_id=?",
  )
    .bind(id)
    .first<{ count: number }>();
  expect(count?.count).toBe(0);
});

it("logs the failing signing stage without key material", async () => {
  const generated = await generatedChain();
  const id = crypto.randomUUID(),
    customer = crypto.randomUUID();
  const bearer = `bmv1.${id}.${base64(crypto.getRandomValues(new Uint8Array(32)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")}`;
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id,enterprise_name,contact_name,contact_email,verified_by,verified_at) VALUES (?,?,?,?,?,?)",
  )
    .bind(customer, "Test", "Test", "test@example.test", "Test", new Date().toISOString())
    .run();
  await env.REGISTRY.prepare(
    "INSERT INTO signing_credentials(id,customer_id,credential_digest) VALUES(?,?,?)",
  )
    .bind(id, customer, await digest(bearer))
    .run();
  const body = await csr(await generatedRsa());
  const request = () =>
    new Request("https://signing.example.test/sign", {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
      body,
    });
  const config: SigningEnv = {
    REGISTRY: env.REGISTRY,
    MDM_VENDOR_PRIVATE_KEY_PEM: generated.privateKey,
    MDM_VENDOR_CERT_PEM: generated.leaf,
  };
  const spy = vi.spyOn(console, "error").mockImplementation(() => {});
  // stageOf clears the spy per scenario, so keep every scenario's calls for the privacy checks.
  const allCalls: unknown[][] = [];
  const stageOf = async (
    signingEnv: SigningEnv,
    policy?: SigningPolicy,
  ): Promise<{ stage: unknown; response: Response }> => {
    spy.mockClear();
    const answered = await handleSigningRequest(request(), signingEnv, policy);
    allCalls.push(...spy.mock.calls);
    const calls = spy.mock.calls.filter((call) => call[0] === "signing failed");
    expect(calls).toHaveLength(1);
    const fields = calls[0]?.[1] as { code: string; stage: unknown };
    expect(fields.code).toBe("signing_unavailable");
    return { stage: fields.stage, response: answered };
  };
  try {
    const keyBody = generated.privateKey.split("\n").slice(1, -1).join("");
    const csrBase64 = base64(body);
    const results = [
      [
        await stageOf({ ...config, MDM_VENDOR_SPKI_SHA256: generated.policy.vendorSPKI }),
        "vendor_chain",
      ],
      [
        await stageOf(config, { ...generated.policy, vendorSPKI: "0".repeat(64) }),
        "vendor_identity",
      ],
      [
        await stageOf(
          {
            ...config,
            REGISTRY: auditHook(env.REGISTRY, async () => {
              throw new Error("test audit unavailable");
            }),
          },
          generated.policy,
        ),
        "audit_insert",
      ],
      [await stageOf({ REGISTRY: env.REGISTRY }, generated.policy), "secrets_missing"],
      [
        await stageOf({ ...config, MDM_VENDOR_PRIVATE_KEY_PEM: "not a key" }, generated.policy),
        "key_import",
      ],
    ] as const;
    for (const [result, stage] of results) {
      expect(result.stage).toBe(stage);
      expect(result.response.status).toBe(503);
      expect(await result.response.text()).toBe("Signing unavailable");
    }
    expect(allCalls).toHaveLength(results.length);
    // PEM line breaks serialise as \n, so compare with whitespace removed.
    const logged = JSON.stringify(allCalls).replace(/\\[nr]|\s/g, "");
    expect(logged).not.toContain(keyBody);
    expect(logged).not.toContain("notakey");
    expect(logged).not.toContain(generated.privateKey.split("\n")[1] ?? "unreachable");
    expect(logged).not.toContain(csrBase64);
    expect(logged).not.toContain("test audit unavailable");
  } finally {
    spy.mockRestore();
  }
}, 30_000);

it("enforces credential expiry, max_uses, rolling signing quota and atomic races while keeping legacy null-limit credentials valid", async () => {
  const { leaf, privateKey, policy } = await generatedChain();
  const boundedPolicy = { ...policy, maxSigningsPerWindow: 2, signingWindowMs: 60 * 60 * 1000 };
  const requestCsr = await csr(await generatedRsa());
  const signingEnv: SigningEnv = {
    REGISTRY: env.REGISTRY,
    MDM_VENDOR_CERT_PEM: leaf,
    MDM_VENDOR_PRIVATE_KEY_PEM: privateKey,
  };
  const customerID = crypto.randomUUID();
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, eligibility_category, verification_notes, verified_by, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      customerID,
      "Quota University",
      "Pat Example",
      "pat@university.example.test",
      "education",
      "Verified institutional domain",
      "fixture-verifier",
      new Date().toISOString(),
    )
    .run();

  const makeCred = async (expiresAt: string | null, maxUses: number | null) => {
    const id = crypto.randomUUID();
    const bearer = `bmv1.${id}.${base64(crypto.getRandomValues(new Uint8Array(32)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "")}`;
    await env.REGISTRY.prepare(
      "INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, max_uses) VALUES (?, ?, ?, ?, ?)",
    )
      .bind(id, customerID, await digest(bearer), expiresAt, maxUses)
      .run();
    return { id, bearer };
  };

  const signWith = (bearer: string, envOverride: SigningEnv = signingEnv) =>
    handleSigningRequest(
      new Request("https://signing.example.test/sign", {
        method: "POST",
        headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
        body: requestCsr,
      }),
      envOverride,
      boundedPolicy,
    );

  // Expired credential is refused before signing.
  const expired = await makeCred(new Date(Date.now() - 60_000).toISOString(), null);
  expect((await signWith(expired.bearer)).status).toBe(401);

  // max_uses = 1 allows one signing and refuses the second with 401.
  const singleUse = await makeCred(new Date(Date.now() + 86_400_000).toISOString(), 1);
  expect((await signWith(singleUse.bearer)).status).toBe(200);
  expect((await signWith(singleUse.bearer)).status).toBe(401);

  // Snapshot carries the customer's eligibility_category.
  const auditRow = await env.REGISTRY.prepare(
    "SELECT eligibility_category FROM signing_audits WHERE credential_id = ?",
  )
    .bind(singleUse.id)
    .first<{ eligibility_category: string }>();
  expect(auditRow?.eligibility_category).toBe("education");

  // Legacy credential with NULL expires_at and NULL max_uses signs up to the rolling window quota, then gets 429.
  const legacy = await makeCred(null, null);
  expect((await signWith(legacy.bearer)).status).toBe(200);
  expect((await signWith(legacy.bearer)).status).toBe(200);
  expect((await signWith(legacy.bearer)).status).toBe(429);

  // Atomic check at final insert catches expiry racing between preliminary check and commit.
  const racing = await makeCred(new Date(Date.now() + 86_400_000).toISOString(), 1);
  const raceEnv: SigningEnv = {
    ...signingEnv,
    REGISTRY: auditHook(env.REGISTRY, async () => {
      await env.REGISTRY.prepare("UPDATE signing_credentials SET expires_at = ? WHERE id = ?")
        .bind(new Date(Date.now() - 1000).toISOString(), racing.id)
        .run();
    }),
  };
  expect((await signWith(racing.bearer, raceEnv)).status).toBe(401);
}, 30_000);

it("enforces Attachment 10 eligibility metadata, credential options and authenticated digest-free export", async () => {
  const serviceEmail = "signing-admin@example.test";
  const origin = "https://signing.example.test";
  // An issuer of its own: the Worker keeps each issuer's keys between requests.
  const access = {
    issuer: "https://access-export.example.test",
    audience: "signing-admin-test",
  };
  const bindings: SigningEnv = { REGISTRY: env.REGISTRY, ADMIN_SERVICE_EMAIL: serviceEmail };
  const run = (request: Request, config: SigningEnv = bindings) =>
    admin(request, config, new URL(request.url).pathname, access);
  const key = await generatedRsa();
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey);
  const fetchSpy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ keys: [{ ...jwk, kid: "test" }] }));
  const encode = (value: Uint8Array) =>
    base64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const headerAndClaims = `${encode(text.encode(JSON.stringify({ alg: "RS256", kid: "test" })))}.${encode(
    text.encode(
      JSON.stringify({
        iss: access.issuer,
        aud: access.audience,
        email: serviceEmail,
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
    ),
  )}`;
  const jwt = `${headerAndClaims}.${encode(
    new Uint8Array(
      await crypto.subtle.sign(rsaAlgorithm, key.privateKey, text.encode(headerAndClaims)),
    ),
  )}`;

  const postJson = (path: string, body: unknown) =>
    run(
      new Request(`${origin}${path}`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": jwt,
          "content-type": "application/json",
          origin,
          "sec-fetch-site": "same-origin",
        },
        body: JSON.stringify(body),
      }),
    );

  try {
    // Missing or personal/consumer eligibility category is refused.
    for (const invalidCategory of [undefined, "", "personal", "consumer", "ENTERPRISE"]) {
      const bad = await postJson("/admin/api/customers", {
        enterprise_name: "Personal User",
        contact_name: "Sam Example",
        contact_email: "sam@example.test",
        ...(invalidCategory !== undefined ? { eligibility_category: invalidCategory } : {}),
        verified_by: "fixture-verifier",
      });
      expect(bad.status).toBe(400);
    }

    // Valid government customer with verification notes succeeds.
    const created = await postJson("/admin/api/customers", {
      enterprise_name: "Civic Agency",
      contact_name: "Alex Example",
      contact_email: "alex@agency.example.test",
      eligibility_category: "government",
      verification_notes: "Verified via official registry",
      verified_by: "fixture-verifier",
    });
    expect(created.status).toBe(201);
    const customer = await created.json<{
      id: string;
      eligibility_category: string;
      verification_notes: string;
    }>();
    expect(customer.eligibility_category).toBe("government");
    expect(customer.verification_notes).toBe("Verified via official registry");

    // Invalid credential options are refused.
    for (const badBody of [
      { expires_in_days: 0 },
      { expires_in_days: 366 },
      { expires_in_days: 1.5 },
      { max_uses: 0 },
      { max_uses: -2 },
      { max_uses: "3" },
    ]) {
      const refused = await postJson(`/admin/api/customers/${customer.id}/credentials`, badBody);
      expect(refused.status).toBe(400);
    }

    // Valid credential issuance stores default expiry (when omitted) and explicit expiry/max_uses.
    const defaultCred = await postJson(`/admin/api/customers/${customer.id}/credentials`, {});
    expect(defaultCred.status).toBe(201);
    const defaultBody = await defaultCred.json<{
      id: string;
      credential: string;
      expires_at: string;
      max_uses: number | null;
    }>();
    expect(typeof defaultBody.expires_at).toBe("string");
    expect(defaultBody.max_uses).toBeNull();

    const boundedCred = await postJson(`/admin/api/customers/${customer.id}/credentials`, {
      expires_in_days: 30,
      max_uses: 3,
    });
    expect(boundedCred.status).toBe(201);
    const boundedBody = await boundedCred.json<{
      id: string;
      credential: string;
      expires_at: string;
      max_uses: number;
    }>();
    expect(boundedBody.max_uses).toBe(3);

    // Export refuses unauthenticated callers and omits credential digests for authenticated callers.
    expect((await run(new Request(`${origin}/admin/api/export`))).status).toBe(401);
    const exported = await run(
      new Request(`${origin}/admin/api/export`, { headers: { "cf-access-jwt-assertion": jwt } }),
    );
    expect(exported.status).toBe(200);
    const payload = await exported.json<{
      exported_at: string;
      customers: Array<{ id: string; eligibility_category: string; verification_notes: string }>;
      credentials: Array<Record<string, unknown>>;
      audits: Array<Record<string, unknown>>;
    }>();
    expect(typeof payload.exported_at).toBe("string");
    const exportedCustomer = payload.customers.find((row) => row.id === customer.id);
    expect(exportedCustomer?.eligibility_category).toBe("government");
    expect(exportedCustomer?.verification_notes).toBe("Verified via official registry");
    const exportedCred = payload.credentials.find((row) => row.id === boundedBody.id);
    expect(exportedCred?.max_uses).toBe(3);
    expect(exportedCred?.expires_at).toBe(boundedBody.expires_at);
    expect("credential_digest" in (exportedCred ?? {})).toBe(false);
    expect(JSON.stringify(payload)).not.toContain(boundedBody.credential);
  } finally {
    fetchSpy.mockRestore();
  }
});

it("writes a checksummed daily registry backup to R2 via scheduled cron and authenticated admin trigger", async () => {
  const serviceEmail = "signing-admin@example.test";
  const origin = "https://signing.example.test";
  // An issuer of its own: the Worker keeps each issuer's keys between requests.
  const access = {
    issuer: "https://access-backup.example.test",
    audience: "signing-admin-test",
  };
  if (!env.BACKUPS) throw new Error("expected BACKUPS binding in test environment");
  const bindings: SigningEnv = {
    REGISTRY: env.REGISTRY,
    BACKUPS: env.BACKUPS,
    ADMIN_SERVICE_EMAIL: serviceEmail,
  };
  const run = (request: Request, config: SigningEnv = bindings) =>
    admin(request, config, new URL(request.url).pathname, access);

  const customerID = crypto.randomUUID();
  const credID = crypto.randomUUID();
  const bearerDigest = await digest(`bmv1.${credID}.synthetic-backup-proof`);
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, eligibility_category, verification_notes, verified_by, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      customerID,
      "Backup Corp",
      "Dana Example",
      "dana@backup.example.test",
      "enterprise",
      "Backup fixture",
      "fixture-verifier",
      new Date().toISOString(),
    )
    .run();
  await env.REGISTRY.prepare(
    "INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, max_uses) VALUES (?, ?, ?, ?, ?)",
  )
    .bind(credID, customerID, bearerDigest, new Date(Date.now() + 86_400_000).toISOString(), 5)
    .run();

  // Direct backup writes backups/YYYY-MM-DD.json with matching SHA-256 and restorable records.
  const fixedDate = new Date("2026-12-06T03:00:00Z");
  const result = await backupRegistry(bindings, fixedDate);
  expect(result.key).toBe("backups/2026-12-06.json");
  expect(result.counts.customers).toBeGreaterThanOrEqual(1);
  expect(result.counts.credentials).toBeGreaterThanOrEqual(1);

  const stored = await env.BACKUPS?.get(result.key);
  expect(stored).not.toBeNull();
  const rawBody = await stored?.text();
  expect(rawBody).toBeDefined();
  expect(await digest(rawBody ?? "")).toBe(result.sha256);
  expect(stored?.customMetadata?.sha256).toBe(result.sha256);
  expect(stored?.customMetadata?.schema_version).toBe("2");
  const parsed = JSON.parse(rawBody ?? "{}") as {
    schema_version: number;
    backed_up_at: string;
    counts: { customers: number; credentials: number; audits: number };
    customers: Array<{ id: string }>;
    credentials: Array<{ id: string; credential_digest: string }>;
    audits: unknown[];
  };
  expect(parsed.schema_version).toBe(2);
  expect(parsed.backed_up_at).toBe("2026-12-06T03:00:00.000Z");
  expect(parsed.customers.some((c) => c.id === customerID)).toBe(true);
  const backedUpCred = parsed.credentials.find((c) => c.id === credID);
  expect(backedUpCred?.credential_digest).toBe(bearerDigest);

  // Missing BACKUPS binding fails closed.
  await expect(backupRegistry({ REGISTRY: env.REGISTRY }, fixedDate)).rejects.toThrow(
    "backup bucket unavailable",
  );

  // Scheduled handler invokes backupRegistry and writes today's key.
  const pending: Promise<unknown>[] = [];
  await worker.scheduled?.(
    {
      cron: "0 3 * * *",
      scheduledTime: fixedDate.getTime(),
      noRetry() {},
    } as ScheduledController,
    bindings,
    {
      waitUntil(promise: Promise<unknown>) {
        pending.push(promise);
      },
      passThroughOnException() {},
    } as unknown as ExecutionContext,
  );
  await Promise.all(pending);

  // Admin POST /admin/api/backup requires Access JWT and same-origin CSRF.
  const key = await generatedRsa();
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey);
  const fetchSpy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ keys: [{ ...jwk, kid: "test" }] }));
  const encode = (value: Uint8Array) =>
    base64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const headerAndClaims = `${encode(text.encode(JSON.stringify({ alg: "RS256", kid: "test" })))}.${encode(
    text.encode(
      JSON.stringify({
        iss: access.issuer,
        aud: access.audience,
        email: serviceEmail,
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
    ),
  )}`;
  const jwt = `${headerAndClaims}.${encode(
    new Uint8Array(
      await crypto.subtle.sign(rsaAlgorithm, key.privateKey, text.encode(headerAndClaims)),
    ),
  )}`;
  try {
    expect((await run(new Request(`${origin}/admin/api/backup`, { method: "POST" }))).status).toBe(
      401,
    );
    expect(
      (
        await run(
          new Request(`${origin}/admin/api/backup`, {
            method: "POST",
            headers: {
              "cf-access-jwt-assertion": jwt,
              origin: "https://other.example.test",
              "sec-fetch-site": "same-origin",
            },
          }),
        )
      ).status,
    ).toBe(403);
    const triggered = await run(
      new Request(`${origin}/admin/api/backup`, {
        method: "POST",
        headers: {
          "cf-access-jwt-assertion": jwt,
          origin,
          "sec-fetch-site": "same-origin",
        },
      }),
    );
    expect(triggered.status).toBe(201);
    const body = await triggered.json<{
      key: string;
      sha256: string;
      counts: { customers: number; credentials: number; audits: number };
    }>();
    expect(body.key).toMatch(/^backups\/\d{4}-\d{2}-\d{2}\.json$/);
    const adminStored = await env.BACKUPS?.get(body.key);
    expect(adminStored?.customMetadata?.sha256).toBe(body.sha256);
    expect(await digest((await adminStored?.text()) ?? "")).toBe(body.sha256);
  } finally {
    fetchSpy.mockRestore();
  }
});

it("takes the admin Access issuer and audience from configuration and refuses without them", async () => {
  const serviceEmail = "signing-admin@example.test";
  const issuer = "https://access.example.test";
  const audience = "0123456789abcdef".repeat(4);
  const configured = {
    REGISTRY: env.REGISTRY,
    ADMIN_SERVICE_EMAIL: serviceEmail,
    ADMIN_ACCESS_ISSUER: issuer,
    ADMIN_ACCESS_AUDIENCE: audience,
  } as SigningEnv;
  const key = await generatedRsa();
  const jwk = await crypto.subtle.exportKey("jwk", key.publicKey);
  const fetchSpy = vi
    .spyOn(globalThis, "fetch")
    .mockImplementation(async () => Response.json({ keys: [{ ...jwk, kid: "test" }] }));
  const encode = (value: Uint8Array) =>
    base64(value).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
  const headerAndClaims = `${encode(text.encode(JSON.stringify({ alg: "RS256", kid: "test" })))}.${encode(
    text.encode(
      JSON.stringify({
        iss: issuer,
        aud: audience,
        email: serviceEmail,
        exp: Math.floor(Date.now() / 1000) + 60,
      }),
    ),
  )}`;
  const jwt = `${headerAndClaims}.${encode(
    new Uint8Array(
      await crypto.subtle.sign(rsaAlgorithm, key.privateKey, text.encode(headerAndClaims)),
    ),
  )}`;
  // No trust argument: the issuer and audience must come from the bindings.
  const get = (config: SigningEnv) =>
    admin(
      new Request("https://signing.example.test/admin/api/customers", {
        headers: { "cf-access-jwt-assertion": jwt },
      }),
      config,
      "/admin/api/customers",
    );
  try {
    expect((await get(configured)).status).toBe(200);
    expect(fetchSpy).toHaveBeenCalledWith(`${issuer}/cdn-cgi/access/certs`, expect.anything());
    for (const override of [
      { ADMIN_ACCESS_ISSUER: "" },
      { ADMIN_ACCESS_ISSUER: `${issuer}/` },
      { ADMIN_ACCESS_ISSUER: "http://access.example.test" },
      { ADMIN_ACCESS_ISSUER: "https://other.example.test" },
      { ADMIN_ACCESS_AUDIENCE: "" },
      { ADMIN_ACCESS_AUDIENCE: "f".repeat(64) },
    ])
      expect((await get({ ...configured, ...override })).status).toBe(401);
    fetchSpy.mockClear();
    const unconfigured = { REGISTRY: env.REGISTRY, ADMIN_SERVICE_EMAIL: serviceEmail };
    expect((await get(unconfigured)).status).toBe(401);
    expect(fetchSpy).not.toHaveBeenCalled();
  } finally {
    fetchSpy.mockRestore();
  }
});

it("refuses to sign at the vendor identity stage when no valid vendor pin is configured", async () => {
  const generated = await generatedChain();
  const id = crypto.randomUUID(),
    customer = crypto.randomUUID();
  const bearer = `bmv1.${id}.${base64(crypto.getRandomValues(new Uint8Array(32)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=/g, "")}`;
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id,enterprise_name,contact_name,contact_email,verified_by,verified_at) VALUES (?,?,?,?,?,?)",
  )
    .bind(customer, "Test", "Test", "test@example.test", "Test", new Date().toISOString())
    .run();
  await env.REGISTRY.prepare(
    "INSERT INTO signing_credentials(id,customer_id,credential_digest) VALUES(?,?,?)",
  )
    .bind(id, customer, await digest(bearer))
    .run();
  const body = await csr(await generatedRsa());
  const request = () =>
    new Request("https://signing.example.test/sign", {
      method: "POST",
      headers: { authorization: `Bearer ${bearer}`, "content-type": "application/pkcs10" },
      body,
    });
  const secrets = {
    REGISTRY: env.REGISTRY,
    MDM_VENDOR_PRIVATE_KEY_PEM: generated.privateKey,
    MDM_VENDOR_CERT_PEM: generated.leaf,
  };
  const spy = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    // The pin is the lowercase hex SHA-256 of the vendor certificate's public key. Absent,
    // empty, malformed or upper case, nothing is signed and the log names the identity stage.
    for (const pin of [undefined, "", "not-a-digest", generated.policy.vendorSPKI.toUpperCase()]) {
      spy.mockClear();
      const config = (
        pin === undefined ? secrets : { ...secrets, MDM_VENDOR_SPKI_SHA256: pin }
      ) as SigningEnv;
      const answered = await handleSigningRequest(request(), config);
      expect(answered.status).toBe(503);
      expect(await answered.text()).toBe("Signing unavailable");
      const calls = spy.mock.calls.filter((call) => call[0] === "signing failed");
      expect(calls).toHaveLength(1);
      const fields = calls[0]?.[1] as { stage: unknown };
      expect(fields.stage).toBe("vendor_identity");
    }
    const count = await env.REGISTRY.prepare(
      "SELECT count(*) AS count FROM signing_audits WHERE credential_id=?",
    )
      .bind(id)
      .first<{ count: number }>();
    expect(count?.count).toBe(0);
  } finally {
    spy.mockRestore();
  }
}, 30_000);

it("ships a default configuration that carries no deployment identity", () => {
  const active = defaultConfiguration
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("#"))
    .join("\n");
  expect(active).not.toMatch(/^\s*\[\[routes\]\]/m);
  expect(active).not.toMatch(/secrets_store_secrets|destinations/);
  expect(active).toMatch(/^database_id = "00000000-0000-0000-0000-000000000000"$/m);
  for (const name of ["ADMIN_ACCESS_ISSUER", "ADMIN_ACCESS_AUDIENCE", "MDM_VENDOR_SPKI_SHA256"])
    expect(active).toMatch(new RegExp(`^${name} = ""$`, "m"));
});

it("builds the signing policy from the configured pin and the pinned Apple chain", () => {
  const pin = "ab".repeat(32);
  expect(signingPolicy({ REGISTRY: env.REGISTRY, MDM_VENDOR_SPKI_SHA256: pin })).toEqual({
    ...appleChainPolicy,
    vendorSPKI: pin,
  });
  expect(signingPolicy({ REGISTRY: env.REGISTRY })).toBeNull();
  expect(signingPolicy({ REGISTRY: env.REGISTRY, MDM_VENDOR_SPKI_SHA256: `${pin} ` })).toBeNull();
});

it("refuses signing with the documented codes and never says whether a credential exists", async () => {
  const hour = 60 * 60 * 1000;
  const ago = (milliseconds: number) => new Date(Date.now() - milliseconds).toISOString();
  const newBearer = (id: string = crypto.randomUUID()) =>
    `bmv1.${id}.${base64(crypto.getRandomValues(new Uint8Array(32)))
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=/g, "")}`;
  const customer = crypto.randomUUID();
  await env.REGISTRY.prepare(
    "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) VALUES (?, 'Codes Ltd', 'Ada Example', 'ada@example.test', 'fixture-verifier', ?)",
  )
    .bind(customer, ago(0))
    .run();
  const issue = async (
    limits: { expires_at?: string; revoked_at?: string; max_uses?: number } = {},
    signings: string[] = [],
  ) => {
    const id = crypto.randomUUID();
    const bearer = newBearer(id);
    await env.REGISTRY.prepare(
      "INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, revoked_at, max_uses) VALUES (?, ?, ?, ?, ?, ?)",
    )
      .bind(
        id,
        customer,
        await digest(bearer),
        limits.expires_at ?? null,
        limits.revoked_at ?? null,
        limits.max_uses ?? null,
      )
      .run();
    for (const signedAt of signings)
      await env.REGISTRY.prepare(
        "INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) VALUES (?, ?, ?, 'Codes Ltd', 'Ada Example', 'ada@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', 'request', 'signed', 'chain', 'test', ?)",
      )
        .bind(crypto.randomUUID(), customer, id, signedAt)
        .run();
    return { id, bearer };
  };
  const post = (bearer: string | null, body: Uint8Array, contentType = "application/pkcs10") =>
    handleSigningRequest(
      new Request("https://signing.example.test/sign", {
        method: "POST",
        headers: {
          "content-type": contentType,
          ...(bearer === null ? {} : { authorization: `Bearer ${bearer}` }),
        },
        body,
      }),
      { REGISTRY: env.REGISTRY },
    );

  const seen = new Map<string, number>();
  const refused = async (reply: Response) => {
    const code = reply.headers.get("error-code") ?? "";
    seen.set(code, reply.status);
    return { status: reply.status, code, body: await reply.text() };
  };
  const spy = vi.spyOn(console, "error").mockImplementation(() => {});
  try {
    const request = await csr(await generatedRsa());
    const active = await issue();

    const method = await handleSigningRequest(new Request("https://signing.example.test/sign"), {
      REGISTRY: env.REGISTRY,
    });
    expect(method.headers.get("allow")).toBe("POST");
    expect((await refused(method)).code).toBe("method_not_allowed");
    expect((await refused(await post(active.bearer, request, "text/plain"))).code).toBe(
      "unsupported_media_type",
    );

    // Everything a caller without a usable credential can try gets one and the same answer.
    const unknown = await refused(await post(newBearer(), request));
    expect(unknown).toEqual({ status: 401, code: "credential_refused", body: "Unauthorized" });
    for (const bearer of [
      null,
      "malformed",
      newBearer(active.id),
      (await issue({ expires_at: ago(hour) })).bearer,
      (await issue({ revoked_at: ago(hour) })).bearer,
    ])
      expect(await refused(await post(bearer, request))).toEqual(unknown);
    // A wrong secret learns nothing about the limits of the credential it names either.
    const used = await issue({ max_uses: 1 }, [ago(48 * hour)]);
    expect(await refused(await post(newBearer(used.id), request))).toEqual(unknown);
    expect((await refused(await post(used.bearer, request))).code).toBe("lifetime_limit_reached");

    // Five signings fill the window, so the fifth newest decides when it opens again: in an hour.
    const busy = await issue(
      {},
      [23.5, 23, 4, 3, 2, 1].map((hours) => ago(hours * hour)),
    );
    const quota = await post(busy.bearer, request);
    const wait = Number(quota.headers.get("retry-after"));
    expect(wait).toBeGreaterThan(3500);
    expect(wait).toBeLessThanOrEqual(3601);
    expect((await refused(quota)).code).toBe("signing_quota_reached");

    expect((await refused(await post(active.bearer, new Uint8Array(16_385)))).code).toBe(
      "request_too_large",
    );
    expect((await refused(await post(active.bearer, bytes(1, 2, 3)))).code).toBe(
      "invalid_certificate_request",
    );
    expect((await refused(await post(active.bearer, request))).code).toBe("signing_unavailable");
  } finally {
    spy.mockRestore();
  }

  const documented = [...signingContract.matchAll(/^\| `(\d{3})` \| `(\w+)` \|/gm)].map(
    ([, status, code]) => [code, Number(status)],
  );
  expect(documented.length).toBeGreaterThan(0);
  expect(Object.fromEntries(documented)).toEqual(Object.fromEntries(seen));
});
