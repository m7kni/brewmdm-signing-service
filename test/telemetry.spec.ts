import { applyD1Migrations, env as bindings } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";

import worker, { type SigningEnv } from "../worker/index";
import * as semconv from "../worker/semconv";
import {
  instrumentD1,
  normaliseEnvironment,
  observeRequest,
  Tracer,
  tracedFetch,
} from "../worker/telemetry";

const TRACES_URL = "https://otlp.example.test/otlp/v1/traces";
const AUTHORIZATION = "Basic dGVzdDp0ZXN0";

interface OtlpAttribute {
  key: string;
  value: { stringValue?: string; intValue?: string };
}
interface OtlpPayload {
  resourceSpans: {
    resource: { attributes: OtlpAttribute[] };
    scopeSpans: { spans: { name: string; kind: number; attributes: OtlpAttribute[] }[] }[];
  }[];
}

const pending: Promise<unknown>[] = [];
const ctx = {
  waitUntil: (promise: Promise<unknown>) => void pending.push(promise),
} as unknown as ExecutionContext;

beforeAll(async () => {
  await applyD1Migrations(bindings.REGISTRY, bindings.TEST_MIGRATIONS);
});

afterEach(() => {
  vi.restoreAllMocks();
  pending.length = 0;
});

function attr(list: OtlpAttribute[], key: string): string | undefined {
  const found = list.find((a) => a.key === key)?.value;
  return found?.stringValue ?? found?.intValue;
}

/** Fake fetch at the process edge: records the OTLP export. */
function captureExport() {
  const exported: { authorization: string | null; payload: OtlpPayload }[] = [];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url =
      typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
    if (url !== TRACES_URL) throw new Error(`unexpected outbound fetch: ${url}`);
    exported.push({
      authorization: new Headers(init?.headers).get("authorization"),
      payload: JSON.parse(String(init?.body)) as OtlpPayload,
    });
    return new Response("{}");
  });
  return exported;
}

function telemetryEnv(deployment: string | undefined): SigningEnv {
  return {
    ...bindings,
    OTLP_EXPORT_ENDPOINT: "https://otlp.example.test/otlp",
    OTLP_EXPORT_AUTHORIZATION_STORE: { get: async () => AUTHORIZATION },
    ...(deployment === undefined ? {} : { DEPLOYMENT_ENVIRONMENT: deployment }),
  } as unknown as SigningEnv;
}

describe("in-code OTLP trace export", () => {
  it.each([
    ["production", "production"],
    [undefined, "production"],
    ["stage", "test"],
    ["test", "test"],
  ])("brewmdm-signing-service with %s deploys as environment %s", async (deployment, expected) => {
    const exported = captureExport();
    const response = await worker.fetch(
      new Request("https://signing.example.test/health"),
      telemetryEnv(deployment),
      ctx,
    );
    expect(response.status).toBe(200);
    await Promise.all(pending);

    expect(exported).toHaveLength(1);
    expect(exported[0]?.authorization).toBe(AUTHORIZATION);
    const resource = exported[0]?.payload.resourceSpans[0]?.resource.attributes ?? [];
    expect(attr(resource, "deployment.environment.name")).toBe(expected);
    expect(attr(resource, "service.name")).toBe("brewmdm-signing-service");
    expect(attr(resource, "service.namespace")).toBe("brewmdm");
    expect(resource.some((a) => a.key === "deployment.environment")).toBe(false);

    const spans = exported[0]?.payload.resourceSpans[0]?.scopeSpans[0]?.spans ?? [];
    expect(spans.filter((s) => s.kind === 2)).toHaveLength(1);
  });

  it("makes D1 statements CLIENT spans with the cloudflare-d1 peer", async () => {
    const tracer = new Tracer();
    const db = instrumentD1(bindings.REGISTRY, "brewmdm-signing-service", tracer);
    await db.prepare("SELECT 1 AS one").first();
    const span = tracer.spans[0];
    expect(span?.kind).toBe(3);
    expect(attr(span?.attributes ?? [], "service.peer.name")).toBe("cloudflare-d1");
    expect(attr(span?.attributes ?? [], "db.system.name")).toBe("cloudflare-d1");
    expect(attr(span?.attributes ?? [], "db.namespace")).toBe("brewmdm-signing-service");
  });

  it("exports nothing, and still serves, when no endpoint is configured", async () => {
    const exported = captureExport();
    const { OTLP_EXPORT_ENDPOINT: _, ...env } = telemetryEnv("production");
    const response = await worker.fetch(new Request("https://signing.example.test/nope"), env, ctx);
    await Promise.all(pending);
    expect(response.status).toBe(404);
    expect(exported).toHaveLength(0);
  });

  it("maps anything that is not production to test", () => {
    expect(normaliseEnvironment("staging")).toBe("test");
    expect(normaliseEnvironment("Production")).toBe("production");
  });

  it("exports scheduled job SERVER span and R2/D1 CLIENT spans with Weaver-declared attributes", async () => {
    const exported = captureExport();
    await worker.scheduled(
      {
        cron: "0 3 * * *",
        scheduledTime: new Date("2026-12-08T03:00:00Z").getTime(),
        noRetry() {},
      } as ScheduledController,
      telemetryEnv("production"),
      ctx,
    );
    await Promise.all(pending);

    expect(exported).toHaveLength(1);
    const spans = exported[0]?.payload.resourceSpans[0]?.scopeSpans[0]?.spans ?? [];
    const jobSpan = spans.find((s) => s.kind === 2);
    expect(jobSpan?.name).toBe(semconv.SPAN_DAILY_REGISTRY_BACKUP);
    expect(attr(jobSpan?.attributes ?? [], semconv.ATTR_FAAS_TRIGGER)).toBe("timer");

    const r2Span = spans.find((s) => s.name === "cloudflare-r2 put");
    expect(r2Span?.kind).toBe(3);
    expect(attr(r2Span?.attributes ?? [], semconv.ATTR_SERVICE_PEER_NAME)).toBe("cloudflare-r2");
    expect(attr(r2Span?.attributes ?? [], semconv.ATTR_RPC_SYSTEM_NAME)).toBe("cloudflare-binding");
    expect(attr(r2Span?.attributes ?? [], semconv.ATTR_RPC_METHOD)).toBe("put");

    const declaredAttrs = new Set(
      Object.entries(semconv)
        .filter(([key]) => key.startsWith("ATTR_"))
        .map(([, value]) => String(value)),
    );
    for (const a of exported[0]?.payload.resourceSpans[0]?.resource.attributes ?? []) {
      expect(declaredAttrs.has(a.key)).toBe(true);
    }
    for (const span of spans) {
      for (const a of span.attributes) {
        expect(declaredAttrs.has(a.key)).toBe(true);
      }
    }
  });

  it("emits CLIENT spans for outbound tracedFetch calls with Weaver-declared HTTP attributes", async () => {
    const outboundUrl = "https://access.example.test/cdn-cgi/access/certs";
    const exported: OtlpPayload[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url =
        typeof input === "string" ? input : input instanceof Request ? input.url : String(input);
      if (url === TRACES_URL) {
        exported.push(JSON.parse(String(init?.body)) as OtlpPayload);
        return new Response("{}");
      }
      if (url === outboundUrl) {
        return new Response('{"keys":[]}');
      }
      throw new Error(`unexpected fetch: ${url}`);
    });

    await observeRequest(
      new Request("https://signing.example.test/admin", { method: "GET" }),
      telemetryEnv("test"),
      ctx,
      (env) => env,
      async (traced) => {
        const res = await tracedFetch(traced)(outboundUrl);
        return new Response(await res.text(), { status: res.status });
      },
    );
    await Promise.all(pending);

    expect(exported).toHaveLength(1);
    const spans = exported[0]?.resourceSpans[0]?.scopeSpans[0]?.spans ?? [];
    const clientSpan = spans.find((s) => s.kind === 3);
    expect(clientSpan?.name).toBe("GET");
    expect(attr(clientSpan?.attributes ?? [], semconv.ATTR_HTTP_REQUEST_METHOD)).toBe("GET");
    expect(attr(clientSpan?.attributes ?? [], semconv.ATTR_SERVER_ADDRESS)).toBe(
      "access.example.test",
    );
    expect(attr(clientSpan?.attributes ?? [], semconv.ATTR_SERVER_PORT)).toBe("443");
    expect(attr(clientSpan?.attributes ?? [], semconv.ATTR_URL_SCHEME)).toBe("https");
    expect(attr(clientSpan?.attributes ?? [], semconv.ATTR_SERVICE_PEER_NAME)).toBe(
      "access.example.test",
    );
  });
});
