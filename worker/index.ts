import {
  ATTR_CODE,
  ATTR_COUNTS,
  ATTR_KEY,
  ATTR_SHA256,
  ATTR_STAGE,
  CODE_VALUES,
  LOG_REGISTRY_BACKUP_COMPLETED,
  LOG_SIGNING_FAILED,
  SERVICE_NAME,
  SPAN_DAILY_REGISTRY_BACKUP,
  STAGE_VALUES,
  type Stage,
} from "./semconv";
import {
  instrumentD1,
  instrumentMethod,
  observeJob,
  observeRequest,
  type TelemetryEnv,
  type Tracer,
  tracedFetch,
} from "./telemetry";
import "reflect-metadata";
import {
  X509Certificate,
  BasicConstraintsExtension,
  KeyUsagesExtension,
  KeyUsageFlags,
  Pkcs10CertificateRequest,
} from "@peculiar/x509";
import { adminPage, readRegistry } from "./admin-page";
import { APPLE_ROOT_CA_PEM, APPLE_WWDR_G3_PEM, vendorCertificateChain } from "./apple-chain";
import { escapeXml } from "./escape";
import { listRecords, parseCursor, type RegistryTable, readAllRecords } from "./registry";

export type SigningPolicy = {
  vendorSPKI: string;
  intermediateDER: string;
  rootDER: string;
  /** The two certificates above the vendor leaf, whose digests the fields above pin. */
  intermediatePEM: string;
  rootPEM: string;
  version: string;
  /** Maximum signings allowed per credential inside signingWindowMs. */
  maxSigningsPerWindow?: number;
  /** Rolling window length in milliseconds for per-credential signing quotas. */
  signingWindowMs?: number;
};
/** The closed set of stages a signing failure is attributed to in the log. */
export type SigningStage = Stage;

/**
 * Apple's public issuing chain for MDM vendor certificates. The vendor leaf pin is not here: it
 * names one operator's certificate, so it comes from configuration (see signingPolicy).
 */
export const appleChainPolicy: Omit<SigningPolicy, "vendorSPKI"> = {
  intermediateDER: "dcf21878c77f4198e4b4614f03d696d89c66c66008d4244e1b99161aac91601f",
  rootDER: "b0b1730ecbc7ff4505142c49f1295e6eda6bcaed7e2c68c5be91b5a11001f024",
  intermediatePEM: APPLE_WWDR_G3_PEM,
  rootPEM: APPLE_ROOT_CA_PEM,
  version: "apple-wwdr-g3-2026-09-04",
};

const MAX_CSR_BYTES = 16_384;
const MAX_PLIST_BYTES = 65_536;
const CERTIFICATE_WARNING_MS = 30 * 24 * 60 * 60 * 1000;
const DEFAULT_SIGNING_WINDOW_LIMIT = 5;
const DEFAULT_SIGNING_WINDOW_MS = 24 * 60 * 60 * 1000;
const DEFAULT_CREDENTIAL_TTL_DAYS = 365;
const MAX_CREDENTIAL_TTL_DAYS = 365;
const MAX_CREDENTIAL_USES = 1000;
const MAX_VERIFICATION_NOTES = 2000;
const MAX_ADMIN_BODY_BYTES = 8192;
const ELIGIBILITY_CATEGORIES = new Set(["enterprise", "education", "government"]);
const SHA256_HEX = /^[0-9a-f]{64}$/;
const ACCESS_AUDIENCE_TAG = /^[\w.-]{8,256}$/;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const encoder = new TextEncoder();
const decoder = new TextDecoder();

export interface SigningEnv extends TelemetryEnv {
  ADMIN_SERVICE_EMAIL?: string;
  /** Origin of the Cloudflare Access team that signs admin JWTs, exactly as their `iss` claim. */
  ADMIN_ACCESS_ISSUER?: string;
  /** Application Audience (AUD) tag of the Access application that guards /admin. */
  ADMIN_ACCESS_AUDIENCE?: string;
  MDM_VENDOR_PRIVATE_KEY_PEM?: string;
  MDM_VENDOR_CERT_PEM?: string;
  /** Lowercase hex SHA-256 of the vendor certificate's DER SubjectPublicKeyInfo. */
  MDM_VENDOR_SPKI_SHA256?: string;
  REGISTRY: D1Database;
  BACKUPS?: R2Bucket;
}

type DerNode = { tag: number; start: number; valueStart: number; end: number };
type CredentialLimits = {
  credential_digest: string;
  expires_at: string | null;
  max_uses: number | null;
};
type ParsedCertificate = {
  raw: Uint8Array;
  subject: Uint8Array;
  issuer: Uint8Array;
  spki: Uint8Array;
  signature: Uint8Array;
  signatureHash: "SHA-1" | "SHA-256";
};

function response(
  body: string,
  status: number,
  contentType = "text/plain",
  headers: Record<string, string> = {},
): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": contentType,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
      ...headers,
    },
  });
}

/**
 * Every refusal of `POST /sign`. The names are a published contract (docs/self-hosting.md), sent in
 * the `error-code` header. A caller that has not proved it holds a credential only ever sees
 * `credential_refused`, so the answer never says whether a credential exists.
 */
const SIGNING_REFUSALS = {
  method_not_allowed: [405, "Send the certificate request with POST."],
  unsupported_media_type: [415, "Send the certificate request as application/pkcs10."],
  credential_refused: [401, "Unauthorized"],
  lifetime_limit_reached: [401, "The credential has reached its lifetime signing limit."],
  signing_quota_reached: [429, "The credential has reached its signing quota. Try again later."],
  request_too_large: [413, `The certificate request is larger than ${MAX_CSR_BYTES} bytes.`],
  invalid_certificate_request: [
    400,
    "The body must be a DER PKCS#10 request with an RSA 2048 key, signed with SHA-256.",
  ],
  signing_unavailable: [503, "Signing unavailable"],
} as const;

function refuseSigning(
  code: keyof typeof SIGNING_REFUSALS,
  headers: Record<string, string> = {},
): Response {
  const [status, message] = SIGNING_REFUSALS[code];
  return response(message, status, "text/plain", { "error-code": code, ...headers });
}

function json(value: unknown, status = 200): Response {
  return response(JSON.stringify(value), status, "application/json");
}

function base64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function decodeBase64(value: string): Uint8Array {
  const binary = atob(value);
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

function decodeBase64Url(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) throw new Error("invalid base64url");
  const padded = value.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((value.length + 3) % 4);
  return decodeBase64(padded);
}

async function sha256(value: Uint8Array): Promise<string> {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", value))]
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}

function equal(left: Uint8Array, right: Uint8Array): boolean {
  let difference = left.length ^ right.length;
  const length = Math.max(left.length, right.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (left[index] ?? 0) ^ (right[index] ?? 0);
  }
  return difference === 0;
}

function readDer(bytes: Uint8Array, offset = 0): DerNode {
  if (offset + 2 > bytes.length) throw new Error("truncated DER");
  const tag = bytes[offset] as number;
  const firstLength = bytes[offset + 1] as number;
  let length = 0;
  let lengthBytes = 0;
  if (firstLength < 0x80) length = firstLength;
  else {
    lengthBytes = firstLength & 0x7f;
    if (lengthBytes === 0 || lengthBytes > 4 || offset + 2 + lengthBytes > bytes.length) {
      throw new Error("invalid DER length");
    }
    if ((bytes[offset + 2] as number) === 0) throw new Error("non-canonical DER length");
    for (let index = 0; index < lengthBytes; index += 1)
      length = length * 256 + (bytes[offset + 2 + index] as number);
    if (length < 0x80) throw new Error("non-canonical DER length");
  }
  const valueStart = offset + 2 + lengthBytes;
  const end = valueStart + length;
  if (end < valueStart || end > bytes.length) throw new Error("truncated DER value");
  return { tag, start: offset, valueStart, end };
}

function derChildren(bytes: Uint8Array, node: DerNode): DerNode[] {
  if (node.tag !== 0x30) throw new Error("expected DER sequence");
  const result: DerNode[] = [];
  for (let offset = node.valueStart; offset < node.end; ) {
    const child = readDer(bytes, offset);
    if (child.end <= offset || child.end > node.end) throw new Error("invalid DER child boundary");
    result.push(child);
    offset = child.end;
  }
  if (result.length === 0) throw new Error("empty DER sequence");
  return result;
}

function slice(bytes: Uint8Array, node: DerNode): Uint8Array {
  return bytes.slice(node.start, node.end);
}

function oid(bytes: Uint8Array, node: DerNode): string {
  if (node.tag !== 0x06 || node.valueStart === node.end) throw new Error("invalid OID");
  const first = bytes[node.valueStart] as number;
  const values = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let index = node.valueStart + 1; index < node.end; index += 1) {
    const byte = bytes[index] as number;
    value = (value << 7) | (byte & 0x7f);
    if ((byte & 0x80) === 0) {
      values.push(value);
      value = 0;
    }
  }
  if (value !== 0) throw new Error("invalid OID");
  return values.join(".");
}

function algorithmOid(bytes: Uint8Array, node: DerNode): string {
  const parts = derChildren(bytes, node);
  return oid(bytes, parts[0] as DerNode);
}

function rsaSignatureHash(algorithm: string): "SHA-1" | "SHA-256" {
  if (algorithm === "1.2.840.113549.1.1.5") return "SHA-1";
  if (algorithm === "1.2.840.113549.1.1.11") return "SHA-256";
  throw new Error("unsupported RSA signature algorithm");
}

function pemToDer(pem: string, label: string): Uint8Array {
  const match = new RegExp(
    `^-----BEGIN ${label}-----\\s*([A-Za-z0-9+/=\\s]+)-----END ${label}-----\\s*$`,
  ).exec(pem);
  if (!match?.[1]) throw new Error("invalid PEM");
  return decodeBase64(match[1].replace(/\s/g, ""));
}

type CertificateHealth = "healthy" | "warning" | "expired" | "missing" | "invalid";

function certificateHealth(pem: string | undefined): CertificateHealth {
  const value = pem?.trim();
  if (!value) return "missing";
  try {
    const certificate = new X509Certificate(pemToDer(value, "CERTIFICATE"));
    const start = certificate.notBefore.getTime();
    const end = certificate.notAfter.getTime();
    const now = Date.now();
    if (!Number.isFinite(start) || !Number.isFinite(end) || start >= end || now < start)
      return "invalid";
    if (now >= end) return "expired";
    return end - now <= CERTIFICATE_WARNING_MS ? "warning" : "healthy";
  } catch {
    return "invalid";
  }
}

function certificatesFromPem(chain: string): Uint8Array[] {
  const matches = [
    ...chain.matchAll(
      /-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+)-----END CERTIFICATE-----/g,
    ),
  ];
  if (matches.length !== 3) throw new Error("expected exactly three certificates");
  const remainder = chain
    .replace(/-----BEGIN CERTIFICATE-----\s*[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----/g, "")
    .trim();
  if (remainder !== "") throw new Error("invalid certificate chain");
  return matches.map((match) => decodeBase64((match[1] as string).replace(/\s/g, "")));
}

function parseCertificate(raw: Uint8Array): ParsedCertificate {
  const outer = readDer(raw);
  if (outer.end !== raw.length) throw new Error("trailing certificate data");
  const outerParts = derChildren(raw, outer);
  if (outerParts.length !== 3 || outerParts[2]?.tag !== 0x03)
    throw new Error("invalid certificate");
  const signatureHash = rsaSignatureHash(algorithmOid(raw, outerParts[1] as DerNode));
  const tbs = outerParts[0] as DerNode;
  const fields = derChildren(raw, tbs);
  const index = fields[0]?.tag === 0xa0 ? 1 : 0;
  if (!equal(slice(raw, fields[index + 1] as DerNode), slice(raw, outerParts[1] as DerNode)))
    throw new Error("certificate signature algorithm mismatch");
  const issuer = fields[index + 2];
  const subject = fields[index + 4];
  const spki = fields[index + 5];
  if (!issuer || !subject || !spki || spki.tag !== 0x30)
    throw new Error("invalid certificate fields");
  const bitString = outerParts[2] as DerNode;
  if (raw[bitString.valueStart] !== 0 || bitString.valueStart + 1 >= bitString.end)
    throw new Error("invalid certificate signature");
  return {
    raw,
    issuer: slice(raw, issuer),
    subject: slice(raw, subject),
    spki: slice(raw, spki),
    signature: raw.slice(bitString.valueStart + 1, bitString.end),
    signatureHash,
  };
}

export async function validatePublicCertificateChain(chain: string): Promise<void> {
  await verifyCertificateChain(certificatesFromPem(chain));
}

export async function verifyArtifactSignature(
  csr: Uint8Array,
  signature: Uint8Array,
  chain: string,
): Promise<boolean> {
  const parsed = await verifyCertificateChain(certificatesFromPem(chain));
  const leafKey = await crypto.subtle.importKey(
    "spki",
    (parsed[0] as ParsedCertificate).spki,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", leafKey, signature, csr);
}

async function verifyCertificateChain(chain: Uint8Array[]): Promise<ParsedCertificate[]> {
  const parsed = chain.map(parseCertificate);
  const now = new Date();
  for (let index = 0; index < chain.length; index++) {
    const cert = new X509Certificate(chain[index] as Uint8Array);
    const constraints = cert.getExtension(BasicConstraintsExtension);
    const usage = cert.getExtension(KeyUsagesExtension);
    if (
      now < cert.notBefore ||
      now >= cert.notAfter ||
      !constraints ||
      !usage ||
      constraints.ca !== index > 0
    )
      throw new Error("certificate policy invalid");
    if (
      !(usage.usages & (index === 0 ? KeyUsageFlags.digitalSignature : KeyUsageFlags.keyCertSign))
    )
      throw new Error("certificate key usage invalid");
    if (index > 0 && constraints.pathLength !== undefined && constraints.pathLength < index - 1)
      throw new Error("certificate path length invalid");
  }
  for (let index = 0; index < parsed.length; index += 1) {
    const certificate = parsed[index] as ParsedCertificate;
    if (certificate.signatureHash === "SHA-1" && index !== parsed.length - 1)
      throw new Error("SHA-1 is allowed only for the self-signed root");
    const issuer = parsed[index + 1] ?? certificate;
    if (!equal(certificate.issuer, issuer.subject)) throw new Error("certificate issuer mismatch");
    const key = await crypto.subtle.importKey(
      "spki",
      issuer.spki,
      { name: "RSASSA-PKCS1-v1_5", hash: certificate.signatureHash },
      false,
      ["verify"],
    );
    const outer = readDer(certificate.raw);
    const tbs = derChildren(certificate.raw, outer)[0] as DerNode;
    if (
      !(await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        key,
        certificate.signature,
        slice(certificate.raw, tbs),
      ))
    ) {
      throw new Error("certificate signature invalid");
    }
  }
  return parsed;
}

export async function validateCertificateRequest(csr: Uint8Array): Promise<CryptoKey> {
  const root = readDer(csr);
  const parts = derChildren(csr, root);
  if (root.end !== csr.length) throw new Error("trailing CSR data");
  if (parts.length !== 3 || parts[2]?.tag !== 0x03) throw new Error("invalid CSR");
  if (algorithmOid(csr, parts[1] as DerNode) !== "1.2.840.113549.1.1.11")
    throw new Error("unsupported CSR signature");
  const requestInfo = parts[0] as DerNode;
  const requestFields = derChildren(csr, requestInfo);
  if (
    requestFields.length !== 4 ||
    requestFields[0]?.tag !== 0x02 ||
    requestFields[1]?.tag !== 0x30 ||
    requestFields[3]?.tag !== 0xa0 ||
    !equal(slice(csr, requestFields[0]), new Uint8Array([2, 1, 0]))
  )
    throw new Error("invalid request info");
  const parsedRequest = new Pkcs10CertificateRequest(csr);
  if (!(await parsedRequest.verify(crypto))) throw new Error("CSR signature invalid");
  const spki = requestFields[2];
  if (spki?.tag !== 0x30) throw new Error("missing CSR public key");
  const spkiFields = derChildren(csr, spki);
  if (algorithmOid(csr, spkiFields[0] as DerNode) !== "1.2.840.113549.1.1.1")
    throw new Error("unsupported CSR public key");
  const bitString = parts[2] as DerNode;
  if (csr[bitString.valueStart] !== 0 || bitString.valueStart + 1 >= bitString.end)
    throw new Error("invalid CSR signature");
  const publicKey = await crypto.subtle.importKey(
    "spki",
    slice(csr, spki),
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["verify"],
  );
  const rsa = publicKey.algorithm as CryptoKeyRsaKeyAlgorithm;
  const exponent = ArrayBuffer.isView(rsa.publicExponent)
    ? new Uint8Array(
        rsa.publicExponent.buffer,
        rsa.publicExponent.byteOffset,
        rsa.publicExponent.byteLength,
      )
    : new Uint8Array(rsa.publicExponent);
  if (rsa.modulusLength !== 2048 || !equal(exponent, new Uint8Array([1, 0, 1])))
    throw new Error("unsupported CSR RSA policy");
  if (
    !(await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      csr.slice(bitString.valueStart + 1, bitString.end),
      slice(csr, requestInfo),
    ))
  ) {
    throw new Error("CSR signature invalid");
  }
  return publicKey;
}

function plist(csr: Uint8Array, signature: Uint8Array, chain: string): Uint8Array {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict><key>PushCertRequestCSR</key><string>${base64(csr)}</string><key>PushCertCertificateChain</key><string>${escapeXml(chain)}</string><key>PushCertSignature</key><string>${base64(signature)}</string></dict></plist>\n`;
  return encoder.encode(base64(encoder.encode(xml)));
}

function unescapeXml(value: string): string {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'");
}

function decodedArtifact(artifact: Uint8Array): {
  csr: Uint8Array;
  signature: Uint8Array;
  chain: string;
} {
  const xml = decoder.decode(decodeBase64(decoder.decode(artifact)));
  const keyCount = [...xml.matchAll(/<key>/g)].length;
  const csr = /<key>PushCertRequestCSR<\/key><(?:data|string)>([^<]+)<\/(?:data|string)>/.exec(
    xml,
  )?.[1];
  const chain = /<key>PushCertCertificateChain<\/key><string>([^<]+)<\/string>/.exec(xml)?.[1];
  const signature = /<key>PushCertSignature<\/key><(?:data|string)>([^<]+)<\/(?:data|string)>/.exec(
    xml,
  )?.[1];
  if (!csr || !chain || !signature || keyCount !== 3) throw new Error("invalid signed artifact");
  return { csr: decodeBase64(csr), signature: decodeBase64(signature), chain: unescapeXml(chain) };
}

class BodyTooLargeError extends Error {}

async function readLimited(request: Request, maximum: number): Promise<Uint8Array> {
  const contentLength = request.headers.get("content-length");
  if (contentLength && (!/^\d+$/.test(contentLength) || Number(contentLength) > maximum))
    throw new BodyTooLargeError("body too large");
  const reader = request.body?.getReader();
  if (!reader) return new Uint8Array();
  const parts: Uint8Array[] = [];
  let length = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    length += value.byteLength;
    if (length > maximum) {
      await reader.cancel();
      throw new BodyTooLargeError("body too large");
    }
    parts.push(value);
  }
  const result = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    result.set(part, offset);
    offset += part.length;
  }
  return result;
}

function credentialFromAuthorization(value: string | null): { id: string; value: string } | null {
  const match =
    /^Bearer (bmv1\.([0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})\.([A-Za-z0-9_-]{43}))$/.exec(
      value ?? "",
    );
  if (!match || !UUID.test(match[2] as string)) return null;
  try {
    const secret = decodeBase64Url(match[3] as string);
    const canonical = base64(secret).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
    if (secret.byteLength !== 32 || canonical !== match[3]) return null;
  } catch {
    return null;
  }
  return { value: match[1] as string, id: match[2] as string };
}

/** Why this credential may not sign now, or null when it may. */
async function credentialRefusal(
  env: SigningEnv,
  credential: { id: string; value: string },
  nowMs: number,
  windowMs: number,
  windowLimit: number,
): Promise<Response | null> {
  const digest = await sha256(encoder.encode(credential.value));
  const result = await env.REGISTRY.prepare(
    "SELECT sc.credential_digest, sc.expires_at, sc.max_uses FROM signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id WHERE sc.id = ? AND sc.revoked_at IS NULL AND vc.revoked_at IS NULL",
  )
    .bind(credential.id)
    .first<CredentialLimits>();
  if (!result || !equal(encoder.encode(digest), encoder.encode(result.credential_digest)))
    return refuseSigning("credential_refused");
  if (result.expires_at !== null && result.expires_at <= new Date(nowMs).toISOString())
    return refuseSigning("credential_refused");
  if (result.max_uses !== null) {
    const total = await env.REGISTRY.prepare(
      "SELECT COUNT(*) AS uses FROM signing_audits WHERE credential_id = ?",
    )
      .bind(credential.id)
      .first<{ uses: number }>();
    if (Number(total?.uses ?? 0) >= result.max_uses) return refuseSigning("lifetime_limit_reached");
  }
  // The quota is full while this signing, the oldest that fills it, is inside the window.
  const filling = await env.REGISTRY.prepare(
    "SELECT signed_at FROM signing_audits WHERE credential_id = ? AND signed_at >= ? ORDER BY signed_at DESC LIMIT 1 OFFSET ?",
  )
    .bind(credential.id, new Date(nowMs - windowMs).toISOString(), windowLimit - 1)
    .first<{ signed_at: string }>();
  if (!filling) return null;
  const waitMs = Date.parse(filling.signed_at) + windowMs - nowMs;
  return refuseSigning("signing_quota_reached", {
    "retry-after": String(Math.floor(waitMs / 1000) + 1),
  });
}

function pemCertificateChain(chain: string): string {
  return certificatesFromPem(chain)
    .map(
      (certificate) =>
        `-----BEGIN CERTIFICATE-----\n${base64(certificate)
          .match(/.{1,64}/g)
          ?.join("\n")}\n-----END CERTIFICATE-----`,
    )
    .join("\n");
}

/**
 * The signing policy of this deployment: Apple's chain plus the configured vendor pin. Null when
 * the pin is absent or malformed, so a deployment that names no vendor certificate signs nothing.
 */
export function signingPolicy(env: SigningEnv): SigningPolicy | null {
  const pin = env.MDM_VENDOR_SPKI_SHA256;
  if (typeof pin !== "string" || !SHA256_HEX.test(pin)) return null;
  return { ...appleChainPolicy, vendorSPKI: pin };
}

function mediaType(request: Request): string | undefined {
  return request.headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
}

export async function handleSigningRequest(
  request: Request,
  env: SigningEnv,
  policy: SigningPolicy | null = signingPolicy(env),
): Promise<Response> {
  if (request.method !== "POST") return refuseSigning("method_not_allowed", { allow: "POST" });
  if (mediaType(request) !== "application/pkcs10") return refuseSigning("unsupported_media_type");
  const credential = credentialFromAuthorization(request.headers.get("authorization"));
  if (!credential) return refuseSigning("credential_refused");
  const windowLimit = policy?.maxSigningsPerWindow ?? DEFAULT_SIGNING_WINDOW_LIMIT;
  const windowMs = policy?.signingWindowMs ?? DEFAULT_SIGNING_WINDOW_MS;
  const refusal = await credentialRefusal(env, credential, Date.now(), windowMs, windowLimit);
  if (refusal) return refusal;
  let csr: Uint8Array;
  try {
    csr = await readLimited(request, MAX_CSR_BYTES);
    await validateCertificateRequest(csr);
  } catch (error) {
    return refuseSigning(
      error instanceof BodyTooLargeError ? "request_too_large" : "invalid_certificate_request",
    );
  }
  if (!env.MDM_VENDOR_PRIVATE_KEY_PEM || !env.MDM_VENDOR_CERT_PEM) {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: STAGE_VALUES.secrets_missing,
    });
    return refuseSigning("signing_unavailable");
  }
  if (!policy) {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: STAGE_VALUES.vendor_identity,
    });
    return refuseSigning("signing_unavailable");
  }
  const chainPem = vendorCertificateChain(
    env.MDM_VENDOR_CERT_PEM,
    policy.intermediatePEM,
    policy.rootPEM,
  );
  let stage: SigningStage = STAGE_VALUES.key_import;
  try {
    const privateKey = await crypto.subtle.importKey(
      "pkcs8",
      pemToDer(env.MDM_VENDOR_PRIVATE_KEY_PEM, "PRIVATE KEY"),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"],
    );
    stage = STAGE_VALUES.vendor_chain;
    const certificates = certificatesFromPem(chainPem);
    const parsedChain = await verifyCertificateChain(certificates);
    const leaf = parsedChain[0],
      intermediate = certificates[1],
      root = certificates[2];
    if (!leaf || !intermediate || !root) throw new Error("missing signing chain");
    stage = STAGE_VALUES.vendor_identity;
    if (
      (await sha256(leaf.spki)) !== policy.vendorSPKI ||
      (await sha256(intermediate)) !== policy.intermediateDER ||
      (await sha256(root)) !== policy.rootDER
    )
      throw new Error("signing identity mismatch");
    stage = STAGE_VALUES.sign;
    const signature = new Uint8Array(
      await crypto.subtle.sign("RSASSA-PKCS1-v1_5", privateKey, csr),
    );
    stage = STAGE_VALUES.self_verify;
    if (!(await verifyArtifactSignature(csr, signature, chainPem)))
      throw new Error("signature self verification failed");
    stage = STAGE_VALUES.artifact;
    const normalizedChain = pemCertificateChain(chainPem);
    const artifact = plist(csr, signature, normalizedChain);
    if (artifact.byteLength > MAX_PLIST_BYTES) throw new Error("plist too large");
    const returned = decodedArtifact(artifact);
    if (!equal(returned.csr, csr) || returned.chain !== normalizedChain)
      throw new Error("artifact mismatch");
    stage = STAGE_VALUES.self_verify;
    if (!(await verifyArtifactSignature(returned.csr, returned.signature, returned.chain)))
      throw new Error("artifact self verification failed");
    stage = STAGE_VALUES.audit_insert;
    const [csrDigest, artifactDigest, chainFingerprint] = await Promise.all([
      sha256(csr),
      sha256(artifact),
      sha256(encoder.encode(normalizedChain)),
    ]);
    const auditID = crypto.randomUUID();
    const commitMs = Date.now();
    const signedAt = new Date(commitMs).toISOString();
    const commitWindowStart = new Date(commitMs - windowMs).toISOString();
    const committed = await env.REGISTRY.prepare(
      `INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, eligibility_category, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) SELECT ?, vc.id, sc.id, vc.enterprise_name, vc.contact_name, vc.contact_email, vc.eligibility_category, vc.verified_by, vc.verified_at, ?, ?, ?, ?, ? FROM signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id WHERE sc.id = ? AND sc.credential_digest = ? AND sc.revoked_at IS NULL AND vc.revoked_at IS NULL AND (sc.expires_at IS NULL OR sc.expires_at > ?) AND (sc.max_uses IS NULL OR (SELECT COUNT(*) FROM signing_audits WHERE credential_id = sc.id) < sc.max_uses) AND (SELECT COUNT(*) FROM signing_audits WHERE credential_id = sc.id AND signed_at >= ?) < ?`,
    )
      .bind(
        auditID,
        csrDigest,
        artifactDigest,
        chainFingerprint,
        policy.version,
        signedAt,
        credential.id,
        await sha256(encoder.encode(credential.value)),
        signedAt,
        commitWindowStart,
        windowLimit,
      )
      .run();
    if (committed.meta.changes !== 1)
      return (
        (await credentialRefusal(env, credential, commitMs, windowMs, windowLimit)) ??
        refuseSigning("credential_refused")
      );
    return response(decoder.decode(artifact), 200);
  } catch {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: stage,
    });
    return refuseSigning("signing_unavailable");
  }
}

type AccessTrust = Readonly<{ issuer: string; audience: string }>;

/**
 * The Access issuer and audience an admin JWT must carry, from configuration. Null when either
 * is absent or malformed, so a deployment that names no Access application has no admin route.
 */
function adminAccessTrust(env: SigningEnv): AccessTrust | null {
  const issuer = env.ADMIN_ACCESS_ISSUER;
  const audience = env.ADMIN_ACCESS_AUDIENCE;
  if (typeof issuer !== "string" || typeof audience !== "string") return null;
  if (!ACCESS_AUDIENCE_TAG.test(audience)) return null;
  try {
    const url = new URL(issuer);
    if (url.protocol !== "https:" || url.origin !== issuer) return null;
  } catch {
    return null;
  }
  return { issuer, audience };
}

function validAdminServiceEmail(value: unknown): value is string {
  if (typeof value !== "string" || value.length > 254) return false;
  const [local, domain, extra] = value.split("@");
  if (extra !== undefined || !local || local.length > 64 || !domain) return false;
  const labels = domain.split(".");
  return (
    /^[a-z0-9_+-]+(?:\.[a-z0-9_+-]+)*$/i.test(local) &&
    labels.length > 1 &&
    labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label))
  );
}

async function accessClaims(
  request: Request,
  serviceEmail: string,
  trust: AccessTrust,
  fetcher: typeof fetch = fetch,
): Promise<Record<string, unknown> | null> {
  const token = request.headers.get("cf-access-jwt-assertion");
  if (!token) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(decoder.decode(decodeBase64Url(parts[0] as string))) as {
      alg?: string;
      kid?: string;
    };
    const claims = JSON.parse(decoder.decode(decodeBase64Url(parts[1] as string))) as Record<
      string,
      unknown
    >;
    if (header.alg !== "RS256" || typeof header.kid !== "string") return null;
    const keysResponse = await fetcher(`${trust.issuer}/cdn-cgi/access/certs`, {
      signal: AbortSignal.timeout(5_000),
      cf: { cacheTtl: 300, cacheEverything: true },
    });
    if (!keysResponse.ok) return null;
    const keys = (await keysResponse.json()) as { keys?: Array<JsonWebKey & { kid?: string }> };
    const key = keys.keys?.find(
      (candidate) => candidate.kid === header.kid && candidate.kty === "RSA",
    );
    if (!key) return null;
    const publicKey = await crypto.subtle.importKey(
      "jwk",
      key,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"],
    );
    if (
      !(await crypto.subtle.verify(
        "RSASSA-PKCS1-v1_5",
        publicKey,
        decodeBase64Url(parts[2] as string),
        encoder.encode(`${parts[0]}.${parts[1]}`),
      ))
    )
      return null;
    const now = Math.floor(Date.now() / 1000);
    const audience = claims.aud;
    if (
      claims.iss !== trust.issuer ||
      !(
        audience === trust.audience ||
        (Array.isArray(audience) && audience.includes(trust.audience))
      ) ||
      claims.email !== serviceEmail ||
      typeof claims.exp !== "number" ||
      claims.exp <= now ||
      (typeof claims.nbf === "number" && claims.nbf > now) ||
      (typeof claims.iat === "number" && claims.iat > now + 60)
    )
      return null;
    return claims;
  } catch {
    return null;
  }
}

function mutationAllowed(request: Request): boolean {
  const origin = request.headers.get("origin");
  const expected = new URL(request.url).origin;
  return origin === expected && request.headers.get("sec-fetch-site") === "same-origin";
}

/** The JSON object of an admin request, or the answer that refuses it. No body reads as `{}`. */
async function adminBody(request: Request): Promise<Record<string, unknown> | Response> {
  try {
    const bytes = await readLimited(request, MAX_ADMIN_BODY_BYTES);
    if (bytes.byteLength === 0) return {};
    if (mediaType(request) !== "application/json")
      return response("Send the body as application/json.", 415);
    const parsed: unknown = JSON.parse(decoder.decode(bytes));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed))
      return parsed as Record<string, unknown>;
  } catch (error) {
    if (error instanceof BodyTooLargeError)
      return response(`The body is larger than ${MAX_ADMIN_BODY_BYTES} bytes.`, 413);
  }
  return response("The body must be a JSON object.", 400);
}

/** Reads the fields of an admin request and collects what is wrong with each one. */
class FieldReader {
  readonly problems: string[] = [];
  constructor(private readonly body: Record<string, unknown>) {}

  /** Text with something other than spaces in it, trimmed. */
  text(name: string, maximum = 512): string {
    const value = this.body[name];
    if (typeof value === "string" && value.trim().length > 0 && value.length <= maximum)
      return value.trim();
    this.problems.push(`${name} must be text of 1 to ${maximum} characters.`);
    return "";
  }

  optionalText(name: string, maximum: number): string {
    const value = this.body[name] ?? "";
    if (typeof value === "string" && value.length <= maximum) return value.trim();
    this.problems.push(`${name} must be text of at most ${maximum} characters.`);
    return "";
  }

  choice(name: string, choices: ReadonlySet<string>): string {
    const value = this.body[name];
    if (typeof value === "string" && choices.has(value)) return value;
    this.problems.push(`${name} must be one of: ${[...choices].join(", ")}.`);
    return "";
  }

  optionalCount(name: string, maximum: number): number | null {
    const value = this.body[name] ?? null;
    if (value === null) return null;
    if (typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= maximum)
      return value;
    this.problems.push(`${name} must be a whole number from 1 to ${maximum}.`);
    return null;
  }

  /** The answer that names every bad field, or null when there is none. */
  refusal(): Response | null {
    return this.problems.length > 0 ? response(this.problems.join(" "), 400) : null;
  }
}

/** The methods each admin route takes. */
const ADMIN_ROUTES: readonly [RegExp, readonly string[]][] = [
  [/^\/admin$/, ["GET"]],
  [/^\/admin\/api\/customers$/, ["GET", "POST"]],
  [/^\/admin\/api\/(credentials|audits|export)$/, ["GET"]],
  [/^\/admin\/api\/backup$/, ["POST"]],
  [/^\/admin\/api\/customers\/[0-9a-f-]+\/(credentials|revoke)$/, ["POST"]],
  [/^\/admin\/api\/credentials\/[0-9a-f-]+\/revoke$/, ["POST"]],
];

/** Answer for a change that matched no active record: it is revoked, or it does not exist. */
async function noActiveRecord(
  env: SigningEnv,
  table: "verified_customers" | "signing_credentials",
  id: string | undefined,
): Promise<Response> {
  const name = table === "verified_customers" ? "customer" : "credential";
  const found = await env.REGISTRY.prepare(`SELECT id FROM ${table} WHERE id = ?`).bind(id).first();
  return found
    ? response(`This ${name} is already revoked.`, 409)
    : response(`There is no ${name} with this id.`, 404);
}

function invalidCursor(name: string): Response {
  return response(`${name} must be a next_cursor value from an earlier page.`, 400);
}

/** Serve the registry only after verifying the Access JWT for the configured service email. */
export async function admin(
  request: Request,
  env: SigningEnv,
  pathname: string,
  trust: AccessTrust | null = adminAccessTrust(env),
): Promise<Response> {
  const serviceEmail = env.ADMIN_SERVICE_EMAIL;
  if (
    !validAdminServiceEmail(serviceEmail) ||
    !trust ||
    !(await accessClaims(request, serviceEmail, trust, tracedFetch(env)))
  )
    return response("Unauthorized", 401);
  if (request.method === "POST" && !mutationAllowed(request))
    return response("Changes are accepted only from the admin page on this hostname.", 403);
  const methods = ADMIN_ROUTES.find(([path]) => path.test(pathname))?.[1];
  if (!methods) return response("Not found", 404);
  if (!methods.includes(request.method))
    return response(`This address accepts ${methods.join(" and ")} only.`, 405, "text/plain", {
      allow: methods.join(", "),
    });
  if (pathname === "/admin") {
    const { searchParams } = new URL(request.url);
    const customers = parseCursor(searchParams.get("customers"));
    const credentials = parseCursor(searchParams.get("credentials"));
    const audits = parseCursor(searchParams.get("audits"));
    if (customers === null) return invalidCursor("customers");
    if (credentials === null) return invalidCursor("credentials");
    if (audits === null) return invalidCursor("audits");
    const registry = await readRegistry(env.REGISTRY, { customers, credentials, audits });
    return response(adminPage(registry, searchParams), 200, "text/html; charset=utf-8");
  }
  const listing = /^\/admin\/api\/(customers|credentials|audits)$/.exec(pathname);
  if (listing && request.method === "GET") {
    const cursor = parseCursor(new URL(request.url).searchParams.get("cursor"));
    if (cursor === null) return invalidCursor("cursor");
    return json(await listRecords(env.REGISTRY, listing[1] as RegistryTable, cursor));
  }
  if (pathname === "/admin/api/export" && request.method === "GET") {
    const { customers, credentials, audits } = await readAllRecords(env.REGISTRY, {
      digests: false,
    });
    return json({
      exported_at: new Date().toISOString(),
      customers: customers.reverse(),
      credentials: credentials.reverse(),
      audits: audits.reverse(),
    });
  }
  if (pathname === "/admin/api/backup" && request.method === "POST") {
    if (!env.BACKUPS) return response("No backup bucket is configured.", 503);
    const result = await backupRegistry(env);
    return json(result, 201);
  }
  if (pathname === "/admin/api/customers" && request.method === "POST") {
    const body = await adminBody(request);
    if (body instanceof Response) return body;
    const fields = new FieldReader(body);
    const customer = {
      id: crypto.randomUUID(),
      enterprise_name: fields.text("enterprise_name"),
      contact_name: fields.text("contact_name"),
      contact_email: fields.text("contact_email"),
      eligibility_category: fields.choice("eligibility_category", ELIGIBILITY_CATEGORIES),
      verification_notes: fields.optionalText("verification_notes", MAX_VERIFICATION_NOTES),
      verified_by: fields.text("verified_by"),
      verified_at: new Date().toISOString(),
    };
    const refusal = fields.refusal();
    if (refusal) return refusal;
    await env.REGISTRY.prepare(
      "INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, eligibility_category, verification_notes, verified_by, verified_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
      .bind(
        customer.id,
        customer.enterprise_name,
        customer.contact_name,
        customer.contact_email,
        customer.eligibility_category,
        customer.verification_notes,
        customer.verified_by,
        customer.verified_at,
      )
      .run();
    return json(customer, 201);
  }
  const customerRevoke = /^\/admin\/api\/customers\/([0-9a-f-]+)\/revoke$/.exec(pathname);
  if (customerRevoke && request.method === "POST") {
    const result = await env.REGISTRY.prepare(
      "UPDATE verified_customers SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
      .bind(new Date().toISOString(), customerRevoke[1])
      .run();
    return result.meta.changes === 1
      ? response("", 204)
      : noActiveRecord(env, "verified_customers", customerRevoke[1]);
  }
  const credentialCreate = /^\/admin\/api\/customers\/([0-9a-f-]+)\/credentials$/.exec(pathname);
  if (credentialCreate && request.method === "POST") {
    const body = await adminBody(request);
    if (body instanceof Response) return body;
    const fields = new FieldReader(body);
    const days =
      fields.optionalCount("expires_in_days", MAX_CREDENTIAL_TTL_DAYS) ??
      DEFAULT_CREDENTIAL_TTL_DAYS;
    const options = {
      expiresAt: new Date(Date.now() + days * 86_400_000).toISOString(),
      maxUses: fields.optionalCount("max_uses", MAX_CREDENTIAL_USES),
    };
    const refusal = fields.refusal();
    if (refusal) return refusal;
    const id = crypto.randomUUID();
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    const bearer = `bmv1.${id}.${base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "")}`;
    const result = await env.REGISTRY.prepare(
      "INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, max_uses) SELECT ?, id, ?, ?, ? FROM verified_customers WHERE id = ? AND revoked_at IS NULL",
    )
      .bind(
        id,
        await sha256(encoder.encode(bearer)),
        options.expiresAt,
        options.maxUses,
        credentialCreate[1],
      )
      .run();
    return result.meta.changes === 1
      ? json(
          { id, credential: bearer, expires_at: options.expiresAt, max_uses: options.maxUses },
          201,
        )
      : noActiveRecord(env, "verified_customers", credentialCreate[1]);
  }
  const credentialRevoke = /^\/admin\/api\/credentials\/([0-9a-f-]+)\/revoke$/.exec(pathname);
  if (credentialRevoke && request.method === "POST") {
    const result = await env.REGISTRY.prepare(
      "UPDATE signing_credentials SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
      .bind(new Date().toISOString(), credentialRevoke[1])
      .run();
    return result.meta.changes === 1
      ? response("", 204)
      : noActiveRecord(env, "signing_credentials", credentialRevoke[1]);
  }
  return response("Not found", 404);
}

const app = {
  async fetch(request: Request, env: SigningEnv): Promise<Response> {
    const { pathname } = new URL(request.url);
    if (pathname === "/health" && request.method === "GET")
      return json({ status: "ok", vendor_certificate: certificateHealth(env.MDM_VENDOR_CERT_PEM) });
    if (pathname === "/sign") return handleSigningRequest(request, env);
    if (pathname === "/admin" || pathname.startsWith("/admin/"))
      return admin(request, env, pathname);
    return response("Not found", 404);
  },
};

export type RegistryBackupResult = {
  key: string;
  sha256: string;
  counts: { customers: number; credentials: number; audits: number };
};

/** Snapshot the full D1 signing registry into R2 (hashed digests only, never plaintext bearers). */
export async function backupRegistry(
  env: SigningEnv,
  now: Date = new Date(),
): Promise<RegistryBackupResult> {
  if (!env.BACKUPS) throw new Error("backup bucket unavailable");
  const { customers, credentials, audits } = await readAllRecords(env.REGISTRY, { digests: true });
  const counts = {
    customers: customers.length,
    credentials: credentials.length,
    audits: audits.length,
  };
  const payload = JSON.stringify({
    schema_version: 2,
    backed_up_at: now.toISOString(),
    counts,
    customers,
    credentials,
    audits,
  });
  const bytes = encoder.encode(payload);
  const checksum = await sha256(bytes);
  const key = `backups/${now.toISOString().slice(0, 10)}.json`;
  await env.BACKUPS.put(key, bytes, {
    httpMetadata: { contentType: "application/json" },
    customMetadata: {
      sha256: checksum,
      schema_version: "2",
      customers: String(counts.customers),
      credentials: String(counts.credentials),
      audits: String(counts.audits),
    },
  });
  return { key, sha256: checksum, counts };
}

/** D1 and R2 calls become CLIENT spans for Tempo's service graph. */
function instrumentEnv(env: SigningEnv, tracer: Tracer): SigningEnv {
  return {
    ...env,
    REGISTRY: instrumentD1(env.REGISTRY, SERVICE_NAME, tracer),
    ...(env.BACKUPS
      ? { BACKUPS: instrumentMethod(env.BACKUPS, "put", "cloudflare-r2", tracer) }
      : {}),
  };
}

// Traces are exported in code (see ./telemetry) so the resource carries
// deployment.environment.name; the native Workers traces export is off.
export default {
  fetch(request: Request, env: SigningEnv, ctx?: ExecutionContext): Promise<Response> {
    return observeRequest(request, env, ctx, instrumentEnv, (traced) => app.fetch(request, traced));
  },
  scheduled(
    controller: ScheduledController,
    env: SigningEnv,
    ctx?: ExecutionContext,
  ): Promise<void> {
    return observeJob(SPAN_DAILY_REGISTRY_BACKUP, env, ctx, instrumentEnv, async (traced) => {
      const result = await backupRegistry(traced, new Date(controller.scheduledTime));
      console.log(LOG_REGISTRY_BACKUP_COMPLETED, {
        [ATTR_KEY]: result.key,
        [ATTR_SHA256]: result.sha256,
        [ATTR_COUNTS]: result.counts,
      });
    });
  },
} satisfies ExportedHandler<SigningEnv>;
