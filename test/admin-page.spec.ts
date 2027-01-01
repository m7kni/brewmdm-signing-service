import { env } from "cloudflare:test";
import { afterEach, beforeAll, expect, it, vi } from "vitest";
import { submitOnce } from "../worker/admin-client";
import worker from "../worker/index";
import { callAdmin, createAccessFixture, serviceEmail, signInAdmin } from "./admin-session";

beforeAll(signInAdmin);

afterEach(() => {
  vi.restoreAllMocks();
});

async function createCustomer(enterpriseName: string, notes = ""): Promise<string> {
  const created = await callAdmin("/admin/api/customers", {
    enterprise_name: enterpriseName,
    contact_name: "Ada Example",
    contact_email: "ada@example.test",
    eligibility_category: "enterprise",
    verification_notes: notes,
    verified_by: "fixture-verifier",
  });
  expect(created.status).toBe(201);
  return (await created.json<{ id: string }>()).id;
}

async function issueCredential(customer: string, options: object) {
  const issued = await callAdmin(`/admin/api/customers/${customer}/credentials`, options);
  expect(issued.status).toBe(201);
  return issued.json<{ id: string; credential: string }>();
}

async function page(): Promise<string> {
  const reply = await callAdmin("/admin");
  expect(reply.status).toBe(200);
  expect(reply.headers.get("content-type")).toBe("text/html; charset=utf-8");
  return reply.text();
}

/** The attributes of every element that matches. */
async function elements(html: string, selector: string): Promise<Record<string, string>[]> {
  const found: Record<string, string>[] = [];
  await new HTMLRewriter()
    .on(selector, {
      element(element) {
        found.push(Object.fromEntries([...element.attributes] as [string, string][]));
      },
    })
    .transform(new Response(html))
    .text();
  return found;
}

/** The one table row that contains `text`. */
function row(html: string, text: string): string {
  const rows = (html.match(/<tr>.*?<\/tr>/gs) ?? []).filter((candidate) =>
    candidate.includes(text),
  );
  expect(rows).toHaveLength(1);
  return rows[0] as string;
}

it("sets response headers only on admin HTML", async () => {
  const access = { issuer: "https://page-access.example.test", audience: "admin-page-test" };
  const { token } = await createAccessFixture(access);
  const headers = { "cf-access-jwt-assertion": await token() };
  const get = (path: string) =>
    worker.fetch(new Request(`https://signing.example.test${path}`, { headers }), {
      REGISTRY: env.REGISTRY,
      ADMIN_SERVICE_EMAIL: serviceEmail,
      ADMIN_ACCESS_ISSUER: access.issuer,
      ADMIN_ACCESS_AUDIENCE: access.audience,
    });

  const html = await get("/admin");
  expect(html.status).toBe(200);
  expect(html.headers.get("content-type")).toBe("text/html; charset=utf-8");
  expect(html.headers.get("content-security-policy"), "admin HTML document policy").toBe(
    "frame-ancestors 'none'",
  );
  expect(html.headers.get("x-frame-options")).toBe("DENY");

  for (const [path, status] of [
    ["/admin/api/customers", 200],
    ["/admin?credentials=x", 400],
  ] as const) {
    const reply = await get(path);
    expect(reply.status).toBe(status);
    expect(reply.headers.get("content-security-policy")).toBeNull();
    expect(reply.headers.get("x-frame-options")).toBeNull();
  }
});

it("puts Issue and Revoke on the rows and shows a credential's uses beside its limit", async () => {
  const customer = await createCustomer("Row Actions Ltd");
  const { id, credential } = await issueCredential(customer, { max_uses: 3 });
  await env.REGISTRY.prepare(
    "INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) VALUES (?, ?, ?, 'Audited Ltd', 'Ada Example', 'ada@example.test', 'fixture-verifier', ?, 'request-digest', 'signed-digest', 'chain', 'test', ?)",
  )
    .bind(crypto.randomUUID(), customer, id, "2026-01-01T00:00:00.000Z", "2026-01-02T03:04:05.000Z")
    .run();
  const html = await page();

  const issuePath = `/admin/api/customers/${customer}/credentials`;
  expect(row(html, issuePath)).toContain(`data-path="/admin/api/customers/${customer}/revoke"`);
  const credentialRow = row(html, `/admin/api/credentials/${id}/revoke`);
  expect(credentialRow).toContain("<td>1 of 3</td>");
  expect(credentialRow).toContain('<td><span class="status status-active">Active</span></td>');
  const audit = row(html, "Audited Ltd");
  expect(audit).toContain("2026-01-02 03:04 UTC");
  expect(audit).toContain("request-digest");

  // The secret half exists only in the reply that issued it.
  expect(html).not.toContain(credential);
  // No form asks for a record id.
  const names = (await elements(html, "input, select, textarea")).map((field) => field.name);
  expect(names).toEqual([
    "enterprise_name",
    "contact_name",
    "contact_email",
    "eligibility_category",
    "verification_notes",
    "verified_by",
    "q",
    "customer_status",
    "credential_status",
    "expires_in_days",
    "max_uses",
  ]);
});

it("starts the row's Issue button name with the words it shows", async () => {
  await createCustomer("Spoken Name Ltd");
  const names = (await elements(await page(), 'button[data-action="issue"]')).map(
    (button) => button["aria-label"],
  );
  expect(names).toContain("Issue credential for Spoken Name Ltd");
  for (const name of names) expect(name).toMatch(/^Issue credential /);
});

it("offers no action on a revoked customer and marks its credentials", async () => {
  const customer = await createCustomer("Revoked Ltd");
  const { id } = await issueCredential(customer, {});
  const revoked = await callAdmin(`/admin/api/customers/${customer}/revoke`, {});
  expect(revoked.status).toBe(204);
  expect(await revoked.text()).toBe("");
  expect(revoked.headers.get("content-type")).toBeNull();
  const html = await page();
  expect(html).not.toContain(`/admin/api/customers/${customer}/`);
  expect(row(html, `/admin/api/credentials/${id}/revoke`)).toContain(
    '<td><span class="status status-customer_revoked">Customer revoked</span></td>',
  );
});

it("escapes stored values in text and attributes", async () => {
  const hostile = `<img src=x onerror=alert(1)>"'&`;
  await createCustomer(hostile, "</td><script>alert(2)</script>");
  const html = await page();
  expect(html).not.toContain("<img");
  expect(html).not.toContain("<script>alert(2)");
  expect(await elements(html, "img")).toEqual([]);
  expect(await elements(html, "script")).toHaveLength(1);
  const escaped = "&lt;img src=x onerror=alert(1)&gt;&quot;&apos;&amp;";
  expect(html).toContain(`<th scope="row">${escaped}</th>`);
  expect(html).toContain(`data-name="${escaped}"`);
  expect(html).toContain("&lt;/td&gt;&lt;script&gt;alert(2)&lt;/script&gt;");
});

it("labels every field, gives every form its own alert and keeps wide tables in scroll regions", async () => {
  const html = await page();
  const fields = await elements(html, "input, select, textarea");
  const labels = (await elements(html, "label")).map((label) => label.for);
  expect(fields.length).toBeGreaterThan(0);
  expect(labels).toEqual(fields.map((field) => field.id));

  const forms = await elements(html, "form");
  expect(forms.map((form) => form.id)).toEqual([
    "customer",
    "filter",
    "refresh",
    "issue",
    "revoke",
  ]);
  for (const { id } of forms) {
    expect(await elements(html, `form#${id} [role="alert"]`)).toHaveLength(1);
    const [submit, ...others] = await elements(html, `form#${id} button[type="submit"]`);
    expect(submit?.["data-busy"]).toMatch(/\w/);
    expect(others).toEqual([]);
  }

  expect(await elements(html, "table")).toHaveLength(3);
  expect(await elements(html, "div.scroll > table")).toHaveLength(3);
});

it("shows the certificate category and offers a backup only when a bucket is bound", async () => {
  const unbound = await page();
  expect(unbound).toContain("Vendor certificate: missing.");
  expect(unbound).toContain("Backups are not configured.");
  expect(await elements(unbound, "form#backup")).toEqual([]);

  // Any use of the bucket throws: loading the page must not read it.
  const bucket = new Proxy({} as R2Bucket, {
    get: () => {
      throw new Error("the page read the bucket");
    },
  });
  const reply = await callAdmin("/admin", undefined, {
    REGISTRY: env.REGISTRY,
    ADMIN_SERVICE_EMAIL: serviceEmail,
    BACKUPS: bucket,
  });
  expect(reply.status).toBe(200);
  const bound = await reply.text();
  expect(await elements(bound, 'form#backup button[type="submit"][data-busy]')).toHaveLength(1);
  expect(await elements(bound, 'form#backup [role="alert"]')).toHaveLength(1);
  expect(await elements(bound, 'form#backup [role="status"]')).toHaveLength(1);
});

it("keeps new credentials outside the records that a refresh replaces", async () => {
  const html = await page();
  expect(await elements(html, "#new-credentials")).toHaveLength(1);
  expect(await elements(html, "#registry")).toHaveLength(1);
  expect(await elements(html, "#registry #new-credentials")).toEqual([]);
  expect(await elements(html, "#registry table")).toHaveLength(3);
});

it("lets operators reach the registry and search without passing the customer form and exposes row counts", async () => {
  const html = await page();
  const jumpIndex = html.indexOf('href="#registry-heading"');
  const customerIndex = html.indexOf('<form id="customer">');
  expect(jumpIndex).toBeGreaterThan(-1);
  expect(customerIndex).toBeGreaterThan(jumpIndex);

  const [details] = await elements(html, "details");
  expect(details).toBeDefined();
  expect(details?.open).toBeUndefined();
  expect(await elements(html, "details form#customer")).toHaveLength(1);

  const [registry] = await elements(html, "#registry");
  expect(Number(registry?.["data-customers"])).toBeGreaterThan(0);
  expect(Number(registry?.["data-credentials"])).toBeGreaterThan(0);
  expect(Number(registry?.["data-audits"])).toBeGreaterThan(0);
  expect(registry?.["data-customers-filtered"]).toBe("false");
  expect(registry?.["data-credentials-filtered"]).toBe("false");
  expect(registry?.["data-audits-filtered"]).toBe("false");
});

/** The parts of a form that `submitOnce` touches. */
function fakeForm() {
  const attributes = new Map<string, string>();
  const part = (textContent: string, dataset: Record<string, string | undefined> = {}) => ({
    textContent: textContent as string | null,
    dataset,
    setAttribute: () => {},
    removeAttribute: () => {},
  });
  const button = part("Save", { busy: "Saving..." });
  const alert = part("");
  return {
    button,
    alert,
    getAttribute: (name: string) => attributes.get(name) ?? null,
    setAttribute: (name: string, value: string) => void attributes.set(name, value),
    removeAttribute: (name: string) => void attributes.delete(name),
    querySelector: (selector: string) => (selector.startsWith("button") ? button : alert),
  };
}

it("ignores a second submit while the first is running, then accepts another", async () => {
  // The page runs this exact function.
  expect(await page()).toContain(submitOnce.toString());

  const form = fakeForm();
  let finish = () => {};
  const send = vi.fn(
    () =>
      new Promise<void>((resolve) => {
        finish = resolve;
      }),
  );
  const first = submitOnce(form, send);
  await submitOnce(form, send);
  expect(send).toHaveBeenCalledTimes(1);
  expect(form.button.textContent).toBe("Saving...");
  expect(form.getAttribute("aria-busy")).toBe("true");

  finish();
  await first;
  expect(form.button.textContent).toBe("Save");
  expect(form.getAttribute("aria-busy")).toBeNull();
  const second = submitOnce(form, send);
  expect(send).toHaveBeenCalledTimes(2);
  finish();
  await second;
});

it("writes a failure to the form's own alert, clears it on retry and frees the form", async () => {
  const form = fakeForm();
  await submitOnce(form, async () => {
    throw new Error("Invalid customer");
  });
  expect(form.alert.textContent).toBe("Invalid customer");
  expect(form.button.textContent).toBe("Save");
  await submitOnce(form, async () => {});
  expect(form.alert.textContent).toBe("");
});
