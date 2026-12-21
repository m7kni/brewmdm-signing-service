import "reflect-metadata";
import { X509CertificateGenerator } from "@peculiar/x509";
import { env } from "cloudflare:test";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import worker from "../worker/index";

const notBefore = new Date("2030-01-01T00:00:00Z");
const notAfter = new Date("2030-04-01T00:00:00Z");
let certificate: string;
let invertedDates: string;

beforeAll(async () => {
  const keys = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, [
    "sign",
    "verify",
  ]);
  if (!("publicKey" in keys)) throw new Error("expected ECDSA keypair");
  const fixture = { name: "CN=synthetic expiry witness", keys };
  certificate = (
    await X509CertificateGenerator.createSelfSigned({ ...fixture, notBefore, notAfter }, crypto)
  ).toString("pem");
  invertedDates = (
    await X509CertificateGenerator.createSelfSigned(
      { ...fixture, notBefore: notAfter, notAfter: notBefore },
      crypto,
    )
  ).toString("pem");
});

afterEach(() => vi.useRealTimers());

it.each([
  ["healthy", "2030-03-01T23:59:59Z", () => certificate],
  ["warning", "2030-03-02T00:00:00Z", () => certificate],
  ["expired", "2030-04-01T00:00:00Z", () => certificate],
  ["missing", "2030-02-01T00:00:00Z", () => undefined],
  ["missing", "2030-02-01T00:00:00Z", () => " \n"],
  ["invalid", "2030-02-01T00:00:00Z", () => "not a certificate"],
  ["invalid", "2030-02-01T00:00:00Z", () => invertedDates],
  ["invalid", "2029-12-31T23:59:59Z", () => certificate],
])("reports bounded certificate health as %s at %s", async (state, now, input) => {
  vi.useFakeTimers({ toFake: ["Date"] });
  vi.setSystemTime(new Date(now));
  const cert = input();
  const health = await worker.fetch(new Request("https://example.test/health"), {
    REGISTRY: env.REGISTRY,
    ...(cert !== undefined ? { MDM_VENDOR_CERT_PEM: cert } : {}),
  });
  expect(health.status).toBe(200);
  expect(await health.json()).toEqual({ status: "ok", vendor_certificate: state });
});
