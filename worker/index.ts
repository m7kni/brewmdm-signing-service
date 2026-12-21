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
import { APPLE_ROOT_CA_PEM, APPLE_WWDR_G3_PEM, vendorCertificateChain } from "./apple-chain";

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
type Customer = {
  id: string;
  enterprise_name: string;
  contact_name: string;
  contact_email: string;
  eligibility_category: string;
  verification_notes: string;
  verified_by: string;
  verified_at: string;
};
type Credential = Customer & {
  credential_id: string;
  credential_digest: string;
  expires_at: string | null;
  max_uses: number | null;
};
type PreliminaryResult =
  | { status: "ok"; credential: Credential }
  | { status: "unauthorized" }
  | { status: "rate_limited" };
type ParsedCertificate = {
  raw: Uint8Array;
  subject: Uint8Array;
  issuer: Uint8Array;
  spki: Uint8Array;
  signature: Uint8Array;
  signatureHash: "SHA-1" | "SHA-256";
};

function response(body: string, status: number, contentType = "text/plain"): Response {
  return new Response(body, {
    status,
    headers: {
      "content-type": contentType,
      "cache-control": "no-store",
      "x-content-type-options": "nosniff",
    },
  });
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

function escapeXml(value: string): string {
  return value.replace(
    /[&<>"']/g,
    (char) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" })[char] as string,
  );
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

async function readLimited(request: Request, maximum: number): Promise<Uint8Array> {
  const contentLength = request.headers.get("content-length");
  if (contentLength && (!/^\d+$/.test(contentLength) || Number(contentLength) > maximum))
    throw new Error("body too large");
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
      throw new Error("body too large");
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

async function preliminaryCredential(
  env: SigningEnv,
  credential: { id: string; value: string },
  nowIso: string,
  windowStartIso: string,
  windowLimit: number,
): Promise<PreliminaryResult> {
  const digest = await sha256(encoder.encode(credential.value));
  const result = await env.REGISTRY.prepare(
    `SELECT sc.id AS credential_id, sc.credential_digest, sc.expires_at, sc.max_uses, vc.id, vc.enterprise_name, vc.contact_name, vc.contact_email, vc.eligibility_category, vc.verification_notes, vc.verified_by, vc.verified_at FROM signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id WHERE sc.id = ? AND sc.revoked_at IS NULL AND vc.revoked_at IS NULL`,
  )
    .bind(credential.id)
    .first<Credential>();
  if (!result || !equal(encoder.encode(digest), encoder.encode(result.credential_digest)))
    return { status: "unauthorized" };
  if (result.expires_at !== null && result.expires_at <= nowIso) return { status: "unauthorized" };
  const usage = await env.REGISTRY.prepare(
    `SELECT COUNT(*) AS total_uses, COALESCE(SUM(CASE WHEN signed_at >= ? THEN 1 ELSE 0 END), 0) AS window_uses FROM signing_audits WHERE credential_id = ?`,
  )
    .bind(windowStartIso, credential.id)
    .first<{ total_uses: number; window_uses: number }>();
  const totalUses = Number(usage?.total_uses ?? 0);
  const windowUses = Number(usage?.window_uses ?? 0);
  if (result.max_uses !== null && totalUses >= result.max_uses) return { status: "unauthorized" };
  if (windowUses >= windowLimit) return { status: "rate_limited" };
  return { status: "ok", credential: result };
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

export async function handleSigningRequest(
  request: Request,
  env: SigningEnv,
  policy: SigningPolicy | null = signingPolicy(env),
): Promise<Response> {
  if (
    request.method !== "POST" ||
    request.headers.get("content-type")?.split(";", 1)[0]?.toLowerCase() !== "application/pkcs10"
  )
    return response("Not found", 404);
  const credential = credentialFromAuthorization(request.headers.get("authorization"));
  if (!credential) return response("Unauthorized", 401);
  const windowLimit = policy?.maxSigningsPerWindow ?? DEFAULT_SIGNING_WINDOW_LIMIT;
  const windowMs = policy?.signingWindowMs ?? DEFAULT_SIGNING_WINDOW_MS;
  const checkMs = Date.now();
  const preliminary = await preliminaryCredential(
    env,
    credential,
    new Date(checkMs).toISOString(),
    new Date(checkMs - windowMs).toISOString(),
    windowLimit,
  );
  if (preliminary.status === "unauthorized") return response("Unauthorized", 401);
  if (preliminary.status === "rate_limited") return response("Too many requests", 429);
  let csr: Uint8Array;
  try {
    csr = await readLimited(request, MAX_CSR_BYTES);
    await validateCertificateRequest(csr);
  } catch {
    return response("Invalid certificate request", 400);
  }
  if (!env.MDM_VENDOR_PRIVATE_KEY_PEM || !env.MDM_VENDOR_CERT_PEM) {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: STAGE_VALUES.secrets_missing,
    });
    return response("Signing unavailable", 503);
  }
  if (!policy) {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: STAGE_VALUES.vendor_identity,
    });
    return response("Signing unavailable", 503);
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
    if (committed.meta.changes !== 1) {
      const recheck = await preliminaryCredential(
        env,
        credential,
        signedAt,
        commitWindowStart,
        windowLimit,
      );
      return recheck.status === "rate_limited"
        ? response("Too many requests", 429)
        : response("Unauthorized", 401);
    }
    return response(decoder.decode(artifact), 200);
  } catch {
    console.error(LOG_SIGNING_FAILED, {
      [ATTR_CODE]: CODE_VALUES.signing_unavailable,
      [ATTR_STAGE]: stage,
    });
    return response("Signing unavailable", 503);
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

async function adminBody(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const bytes = await readLimited(request, 8192);
    const parsed: unknown = JSON.parse(decoder.decode(bytes));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function optionalAdminBody(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const bytes = await readLimited(request, 8192);
    if (bytes.byteLength === 0) return {};
    const parsed: unknown = JSON.parse(decoder.decode(bytes));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function validString(value: unknown, maximum = 512): value is string {
  return typeof value === "string" && value.trim().length > 0 && value.length <= maximum;
}

function validEligibilityCategory(value: unknown): value is string {
  return typeof value === "string" && ELIGIBILITY_CATEGORIES.has(value);
}

function parseCredentialOptions(
  body: Record<string, unknown>,
): { expiresAt: string; maxUses: number | null } | null {
  let ttlDays = DEFAULT_CREDENTIAL_TTL_DAYS;
  if (body.expires_in_days !== undefined) {
    if (
      typeof body.expires_in_days !== "number" ||
      !Number.isSafeInteger(body.expires_in_days) ||
      body.expires_in_days < 1 ||
      body.expires_in_days > MAX_CREDENTIAL_TTL_DAYS
    )
      return null;
    ttlDays = body.expires_in_days;
  }
  let maxUses: number | null = null;
  if (body.max_uses !== undefined && body.max_uses !== null) {
    if (
      typeof body.max_uses !== "number" ||
      !Number.isSafeInteger(body.max_uses) ||
      body.max_uses < 1 ||
      body.max_uses > MAX_CREDENTIAL_USES
    )
      return null;
    maxUses = body.max_uses;
  }
  const expiresAt = new Date(Date.now() + ttlDays * 86_400_000).toISOString();
  return { expiresAt, maxUses };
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
  if (pathname === "/admin" && request.method === "GET")
    return response(adminPage(), 200, "text/html; charset=utf-8");
  if (request.method === "POST" && !mutationAllowed(request)) return response("Forbidden", 403);
  if (pathname === "/admin/api/customers" && request.method === "GET")
    return json(
      (
        await env.REGISTRY.prepare(
          "SELECT * FROM verified_customers ORDER BY created_at DESC",
        ).all()
      ).results,
    );
  if (pathname === "/admin/api/credentials" && request.method === "GET")
    return json(
      (
        await env.REGISTRY.prepare(
          "SELECT id, customer_id, created_at, expires_at, max_uses, revoked_at FROM signing_credentials ORDER BY created_at DESC",
        ).all()
      ).results,
    );
  if (pathname === "/admin/api/audits" && request.method === "GET")
    return json(
      (await env.REGISTRY.prepare("SELECT * FROM signing_audits ORDER BY signed_at DESC").all())
        .results,
    );
  if (pathname === "/admin/api/export" && request.method === "GET") {
    const [customers, credentials, audits] = await env.REGISTRY.batch([
      env.REGISTRY.prepare("SELECT * FROM verified_customers ORDER BY created_at DESC"),
      env.REGISTRY.prepare(
        "SELECT id, customer_id, created_at, expires_at, max_uses, revoked_at FROM signing_credentials ORDER BY created_at DESC",
      ),
      env.REGISTRY.prepare("SELECT * FROM signing_audits ORDER BY signed_at DESC"),
    ]);
    return json({
      exported_at: new Date().toISOString(),
      customers: customers?.results ?? [],
      credentials: credentials?.results ?? [],
      audits: audits?.results ?? [],
    });
  }
  if (pathname === "/admin/api/backup" && request.method === "POST") {
    if (!env.BACKUPS) return response("Backup unavailable", 503);
    const result = await backupRegistry(env);
    return json(result, 201);
  }
  if (pathname === "/admin/api/customers" && request.method === "POST") {
    const body = await adminBody(request);
    if (
      !body ||
      !validString(body.enterprise_name) ||
      !validString(body.contact_name) ||
      !validString(body.contact_email) ||
      !validEligibilityCategory(body.eligibility_category) ||
      !validString(body.verified_by)
    )
      return response("Invalid customer", 400);
    if (
      body.verification_notes !== undefined &&
      (typeof body.verification_notes !== "string" ||
        body.verification_notes.length > MAX_VERIFICATION_NOTES)
    )
      return response("Invalid customer", 400);
    const customer = {
      id: crypto.randomUUID(),
      enterprise_name: body.enterprise_name.trim(),
      contact_name: body.contact_name.trim(),
      contact_email: body.contact_email.trim(),
      eligibility_category: body.eligibility_category,
      verification_notes:
        typeof body.verification_notes === "string" ? body.verification_notes.trim() : "",
      verified_by: body.verified_by.trim(),
      verified_at: new Date().toISOString(),
    };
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
    return result.meta.changes === 1 ? response("", 204) : response("Not found", 404);
  }
  const credentialCreate = /^\/admin\/api\/customers\/([0-9a-f-]+)\/credentials$/.exec(pathname);
  if (credentialCreate && request.method === "POST") {
    const body = await optionalAdminBody(request);
    if (!body) return response("Invalid credential options", 400);
    const options = parseCredentialOptions(body);
    if (!options) return response("Invalid credential options", 400);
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
      : response("Not found", 404);
  }
  const credentialRevoke = /^\/admin\/api\/credentials\/([0-9a-f-]+)\/revoke$/.exec(pathname);
  if (credentialRevoke && request.method === "POST") {
    const result = await env.REGISTRY.prepare(
      "UPDATE signing_credentials SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
    )
      .bind(new Date().toISOString(), credentialRevoke[1])
      .run();
    return result.meta.changes === 1 ? response("", 204) : response("Not found", 404);
  }
  return response("Not found", 404);
}

function adminPage(): string {
  return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BrewMDM vendor signing</title><style>body{font-family:system-ui,sans-serif;max-width:70rem;margin:2rem auto;padding:0 1rem}form,section{margin-block:2rem}input,select{display:block;margin:.5rem 0;padding:.5rem;width:100%;max-width:30rem}button{padding:.5rem 1rem}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><main><h1>Vendor signing registry</h1><p>New credentials are shown once. Put them in deployment custody immediately.</p><form id="customer"><h2>Verify customer</h2><input name="enterprise_name" placeholder="Enterprise name" required><input name="contact_name" placeholder="Named contact" required><input name="contact_email" type="email" placeholder="Contact email" required><select name="eligibility_category" required><option value="enterprise">Commercial enterprise</option><option value="education">Educational institution</option><option value="government">Government agency</option></select><input name="verification_notes" placeholder="Verification notes (optional)"><input name="verified_by" placeholder="Verifier" required><button>Save verification</button></form><form id="credential"><h2>Issue credential</h2><input name="customer_id" placeholder="Verified customer UUID" required><input name="expires_in_days" type="number" min="1" max="365" value="365" placeholder="Expiry in days (1-365)"><input name="max_uses" type="number" min="1" max="1000" placeholder="Max uses (optional)"><button>Issue credential</button></form><form id="revoke"><h2>Revoke access</h2><label>Record type <select name="kind"><option value="customers">Customer verification</option><option value="credentials">Credential</option></select></label><input name="id" placeholder="Record UUID" required><button>Revoke record</button></form><section><h2>Registry</h2><button id="refresh">Refresh records</button> <a href="/admin/api/export" download="vendor-signing-registry.json">Export JSON</a><pre id="output"></pre></section></main><script>const output=document.querySelector('#output');const request=async(path,options={})=>{const response=await fetch(path,{...options,headers:{'content-type':'application/json',...(options.headers||{})}});const body=await response.text();if(!response.ok)throw new Error(body||response.statusText);return body?JSON.parse(body):null};document.querySelector('#customer').addEventListener('submit',async event=>{event.preventDefault();const form=new FormData(event.currentTarget);try{await request('/admin/api/customers',{method:'POST',body:JSON.stringify(Object.fromEntries(form))});await refresh()}catch(error){output.textContent=error.message}});document.querySelector('#credential').addEventListener('submit',async event=>{event.preventDefault();const form=new FormData(event.currentTarget);const id=form.get('customer_id');const payload={};const ttl=form.get('expires_in_days');if(ttl)payload.expires_in_days=Number(ttl);const maxUses=form.get('max_uses');if(maxUses)payload.max_uses=Number(maxUses);try{const result=await request('/admin/api/customers/'+encodeURIComponent(id)+'/credentials',{method:'POST',body:JSON.stringify(payload)});output.textContent='Copy this credential now. It is not stored in plaintext:\\n'+result.credential}catch(error){output.textContent=error.message}});document.querySelector('#revoke').addEventListener('submit',async event=>{event.preventDefault();const form=new FormData(event.currentTarget);try{await request('/admin/api/'+encodeURIComponent(form.get('kind'))+'/'+encodeURIComponent(form.get('id'))+'/revoke',{method:'POST',body:'{}'});await refresh()}catch(error){output.textContent=error.message}});async function refresh(){try{const [customers,credentials,audits]=await Promise.all(['/admin/api/customers','/admin/api/credentials','/admin/api/audits'].map(path=>request(path)));output.textContent=JSON.stringify({customers,credentials,audits},null,2)}catch(error){output.textContent=error.message}}document.querySelector('#refresh').addEventListener('click',refresh);refresh()</script></html>`;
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
  const [customers, credentials, audits] = await env.REGISTRY.batch([
    env.REGISTRY.prepare("SELECT * FROM verified_customers ORDER BY created_at ASC"),
    env.REGISTRY.prepare("SELECT * FROM signing_credentials ORDER BY created_at ASC"),
    env.REGISTRY.prepare("SELECT * FROM signing_audits ORDER BY signed_at ASC"),
  ]);
  const customerRows = customers?.results ?? [];
  const credentialRows = credentials?.results ?? [];
  const auditRows = audits?.results ?? [];
  const counts = {
    customers: customerRows.length,
    credentials: credentialRows.length,
    audits: auditRows.length,
  };
  const payload = JSON.stringify({
    schema_version: 2,
    backed_up_at: now.toISOString(),
    counts,
    customers: customerRows,
    credentials: credentialRows,
    audits: auditRows,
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
