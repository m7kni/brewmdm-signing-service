import { env } from "cloudflare:test";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { adminClient, submitOnce } from "../worker/admin-client";
import { callAdmin, signInAdmin } from "./admin-session";
import { forwardProxy } from "./d1-proxy";

// Three pages of customers. The oldest five hold one credential in each state.
const CUSTOMERS = 205;

beforeAll(async () => {
  await signInAdmin();
  const count = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)";
  const credential = (id: number, expires: string | null, uses: number | null, revoked: boolean) =>
    env.REGISTRY.prepare(
      "INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, max_uses, revoked_at) VALUES (?, ?, ?, ?, ?, ?)",
    ).bind(
      `credential-${id}`,
      `customer-${id}`,
      `digest-${id}`,
      expires,
      uses,
      revoked ? "2026-01-01T00:00:00.000Z" : null,
    );
  await env.REGISTRY.batch([
    env.REGISTRY.prepare(
      `INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) ${count} SELECT 'customer-' || i, 'Enterprise ' || i || '.', 'Ada Example', 'ada' || i || '@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z' FROM n`,
    ).bind(CUSTOMERS),
    credential(1, null, null, false),
    credential(2, null, null, true),
    credential(3, null, null, false),
    credential(4, "2020-01-01T00:00:00.000Z", null, false),
    credential(5, "2999-01-01T00:00:00.000Z", 1, false),
    env.REGISTRY.prepare(
      "UPDATE verified_customers SET revoked_at = '2026-01-01T00:00:00.000Z' WHERE id = 'customer-3'",
    ),
    env.REGISTRY.prepare(
      "INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) VALUES ('audit-5', 'customer-5', 'credential-5', 'Enterprise 5.', 'Ada Example', 'ada5@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', 'request-five', 'signed-five', 'chain', 'test', '2026-01-02T00:00:00.000Z')",
    ),
  ]);
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

async function page(query = ""): Promise<string> {
  const reply = await callAdmin(`/admin${query}`);
  expect(reply.status).toBe(200);
  return reply.text();
}

/** The numbers of the customers, and of the credentials, that have a row. */
const customers = (html: string) =>
  [...html.matchAll(/<th scope="row">Enterprise (\d+)\.</g)].map((match) => Number(match[1]));
const credentials = (html: string) =>
  [...html.matchAll(/<th scope="row"><code>credential-(\d+)</g)].map((match) => Number(match[1]));

/** Where a pager button goes. */
const path = (html: string, label: string) =>
  new RegExp(`data-path="([^"]+)">${label}<`).exec(html)?.[1]?.replaceAll("&amp;", "&") ?? "";

it("searches the whole registry, not only the page on show, ignoring case", async () => {
  const html = await page("?q=ENTERPRISE+5.");
  expect(customers(html)).toEqual([5]);
  expect(credentials(html)).toEqual([5]);
  expect(html).toContain("request-five");

  const byDigest = await page("?q=signed-five");
  expect(customers(byDigest)).toEqual([]);
  expect(byDigest).toContain("No matching records.");
  expect(byDigest).toContain("request-five");

  expect(credentials(await page("?q=credential-4"))).toEqual([4]);
  expect(customers(await page("?q=ada17%40example"))).toEqual([17]);
});

it("filters customers and credentials by the status their rows show", async () => {
  expect(customers(await page("?customer_status=revoked"))).toEqual([3]);
  const active = await page("?customer_status=active&q=Enterprise+3.");
  expect(customers(active)).toEqual([]);

  for (const [status, found] of [
    ["active", 1],
    ["revoked", 2],
    ["customer_revoked", 3],
    ["expired", 4],
    ["used_up", 5],
  ] as const) {
    const html = await page(`?credential_status=${status}`);
    expect(credentials(html), status).toEqual([found]);
    expect(html).toContain(`<span class="status status-${status}">`);
  }

  for (const query of ["customer_status=used_up", "credential_status=toString"])
    expect((await callAdmin(`/admin?${query}`)).status, query).toBe(400);
});

it("goes back one page at a time and keeps the filters", async () => {
  const first = await page("?q=Enterprise&customer_status=active");
  expect(path(first, "Show newer customers")).toBe("");
  const second = await page(path(first, "Show older customers").slice("/admin".length));
  const third = await page(path(second, "Show older customers").slice("/admin".length));
  expect(customers(third)).toHaveLength(4);

  const back = path(third, "Show newer customers");
  expect(back).toContain("q=Enterprise");
  expect(back).toContain("customer_status=active");
  const again = await page(back.slice("/admin".length));
  expect(customers(again)).toEqual(customers(second));
  const start = await page(path(again, "Show newer customers").slice("/admin".length));
  expect(customers(start)).toEqual(customers(first));
  expect((await callAdmin("/admin?customers=5,x")).status).toBe(400);
});

it("shows the filters in force, escaped", async () => {
  const html = await page("?q=%22%3Cb%3E&credential_status=expired");
  expect(html).toContain('value="&quot;&lt;b&gt;"');
  expect(html).not.toContain("<b>");
  expect(html).toContain('<option value="expired" selected>');
});

it("sets Revoke apart by shape as well as colour and hides the empty credential panel", async () => {
  const html = await page("?q=Enterprise+1.");
  const revokes = html.match(/<button[^>]*>Revoke<\/button>/g) ?? [];
  // The customer's row, the credential's row and the confirmation.
  expect(revokes).toHaveLength(3);
  for (const button of revokes) expect(button).toContain('class="danger"');
  expect(html).toContain('button.danger::before{content:"⚠');
  expect(html).toContain('<h2 id="revoke-title">Revoke <span data-name></span>?</h2>');
  expect(html).toContain("#new-credentials-section:not(:has(article)){display:none}");
  expect(html).toContain('<section id="new-credentials-section"');
});

it("shows per-table loaded-row match cues only when a search or filter is active", async () => {
  const unfiltered = await page();
  expect(unfiltered).not.toContain('class="match-cues"');
  expect(unfiltered).not.toContain('class="table-cue"');
  expect(unfiltered).toContain('data-customers="100"');
  expect(unfiltered).toContain('data-customers-more="true"');
  expect(unfiltered).toContain('data-customers-filtered="false"');

  const byDigest = await page("?q=signed-five");
  expect(byDigest).toContain('class="match-cues"');
  expect(byDigest).toContain('<a href="#customers-title">Customers</a>: No matches in loaded rows');
  expect(byDigest).toContain(
    '<a href="#credentials-title">Credentials</a>: No matches in loaded rows',
  );
  expect(byDigest).toContain('<a href="#audits-title">Signing audits</a>: 1 match in loaded rows');
  expect(byDigest).toContain('<p class="table-cue">1 match in loaded rows</p>');

  const pagedSearch = await page("?q=Enterprise");
  expect(pagedSearch).toContain(
    '<p class="table-cue">100 matches in loaded rows (more available)</p>',
  );

  const statusOnly = await page("?customer_status=revoked");
  expect(statusOnly).toContain('<p class="table-cue">1 match in loaded rows</p>');
  expect(statusOnly).toContain('<p class="table-cue">5 shown in loaded rows, not filtered</p>');
  expect(statusOnly).toContain('<p class="table-cue">1 shown in loaded rows, not filtered</p>');
});

type FakeElement = ReturnType<typeof fakeProperties> & {
  querySelector(selector: string): FakeElement;
};

function fakeProperties(name: string, focused: string[]) {
  const listeners = new Map<string, (event: unknown) => void>();
  const attributes = new Map<string, string>();
  return {
    textContent: "",
    value: "",
    dataset: {} as Record<string, string>,
    childNodes: [],
    entries: [] as [string, string][],
    listeners,
    addEventListener: (type: string, listener: (event: unknown) => void) =>
      void listeners.set(type, listener),
    getAttribute: (key: string) => attributes.get(key) ?? null,
    setAttribute: (key: string, value: string) => void attributes.set(key, value),
    removeAttribute: (key: string) => void attributes.delete(key),
    replaceChildren: () => {},
    focus: () => void focused.push(name),
    reset: () => {},
    showModal: () => {},
    close: () => {},
  };
}

function registryDataset(html: string): Record<string, string> {
  const tag = /<div id="registry"([^>]*)>/.exec(html)?.[1] ?? "";
  const dataset: Record<string, string> = {};
  for (const [, rawName, value] of tag.matchAll(/\bdata-([a-z-]+)="([^"]*)"/g)) {
    if (!rawName || value === undefined) continue;
    const key = rawName.replace(/-([a-z])/g, (_, letter: string) => letter.toUpperCase());
    dataset[key] = value;
  }
  return dataset;
}

/** Just enough of a browser page for `adminClient`: every selector finds an element. */
function fakeElement(name: string, focused: string[]): FakeElement {
  const children = new Map<string, FakeElement>();
  return {
    ...fakeProperties(name, focused),
    querySelector(selector: string) {
      const found = children.get(selector) ?? fakeElement(selector, focused);
      children.set(selector, found);
      return found;
    },
  };
}

describe("the page's script", () => {
  function load(search: string, reply?: (url: string) => Promise<Response> | Response) {
    const focused: string[] = [];
    const fetched: string[] = [];
    const addresses: string[] = [];
    const document = fakeElement("document", focused);
    vi.stubGlobal("document", document);
    vi.stubGlobal("location", { pathname: "/admin", search });
    vi.stubGlobal("history", {
      replaceState: (_data: unknown, _unused: string, url: string) => void addresses.push(url),
    });
    vi.stubGlobal("addEventListener", () => {});
    vi.stubGlobal("fetch", async (url: string) => {
      fetched.push(url);
      return reply ? reply(url) : new Response("<html></html>");
    });
    vi.stubGlobal(
      "DOMParser",
      class {
        parseFromString(text: string) {
          const parsed = fakeElement("parsed", focused);
          parsed.querySelector("#registry").dataset = registryDataset(text);
          return parsed;
        }
      },
    );
    vi.stubGlobal(
      "FormData",
      class {
        readonly entries: [string, string][];
        constructor(form: { entries: [string, string][] }) {
          this.entries = form.entries;
        }
        [Symbol.iterator]() {
          return this.entries[Symbol.iterator]();
        }
      },
    );
    adminClient(submitOnce);
    const fire = (selector: string, type: string, target: unknown = null) =>
      document.querySelector(selector).listeners.get(type)?.({ target, preventDefault: () => {} });
    const shows = async (url: string) => {
      await vi.waitFor(() => expect(addresses.at(-1)).toBe(url));
      expect(fetched.at(-1)).toBe(url);
    };
    return { document, focused, addresses, fire, shows };
  }

  /** Hold every read until the test answers it. A change is answered at once. */
  function holdReads() {
    const fetched: string[] = [];
    const held: ((reply: Response) => void)[] = [];
    vi.stubGlobal("fetch", (url: string, options: { method?: string }) => {
      fetched.push(url);
      if (options.method === "POST") return Promise.resolve(new Response("{}"));
      return new Promise<Response>((resolve) => void held.push(resolve));
    });
    const answer = () => held.shift()?.(new Response("<html></html>"));
    return { fetched, answer };
  }

  const oldPager = {
    closest: () => ({
      dataset: { action: "page", table: "customers", path: "/admin?q=old&customers=100" },
    }),
  };

  it("refreshes the page the address names", async () => {
    const { fire, shows } = load("?q=ada&customers=150");
    fire("#refresh", "submit");
    await shows("/admin?q=ada&customers=150");
  });

  it("stays at the table it paged and keeps the address in step", async () => {
    const { focused, fire, shows } = load("?q=ada&credentials=9");
    const button = { dataset: { action: "page", table: "credentials", path: "/admin?q=ada" } };
    fire("#registry", "click", { closest: () => button });
    await shows("/admin?q=ada");
    await vi.waitFor(() => expect(focused).toEqual(["#credentials-title"]));
  });

  it("searches without leaving the page, so a shown credential stays", async () => {
    const { document, fire, shows } = load("");
    document.querySelector("#filter").entries = [
      ["q", "Ada Ltd"],
      ["customer_status", ""],
      ["credential_status", "active"],
    ];
    fire("#filter", "submit");
    await shows("/admin?q=Ada+Ltd&credential_status=active");
  });

  it("does not page from the old records while a search is in flight", async () => {
    const { document, addresses, fire } = load("?q=old");
    const filter = document.querySelector("#filter");
    filter.entries = [["q", "new"]];
    const { fetched, answer } = holdReads();
    fire("#filter", "submit");
    fire("#registry", "click", oldPager);
    expect(fetched).toEqual(["/admin?q=new"]);

    answer();
    await vi.waitFor(() => expect(filter.getAttribute("aria-busy")).toBeNull());
    expect(addresses).toEqual(["/admin?q=new"]);
    // Once the search has answered, paging works again.
    fire("#registry", "click", oldPager);
    expect(fetched).toEqual(["/admin?q=new", "/admin?q=old&customers=100"]);
  });

  it("does not page from the old records while a saved customer clears the filters", async () => {
    const { addresses, fire } = load("?q=old");
    const { fetched, answer } = holdReads();
    fire("#customer", "submit");
    await vi.waitFor(() => expect(fetched).toEqual(["/admin/api/customers", "/admin"]));
    fire("#registry", "click", oldPager);
    expect(fetched).toEqual(["/admin/api/customers", "/admin"]);

    answer();
    await vi.waitFor(() => expect(addresses).toEqual(["/admin"]));
    fire("#registry", "click", oldPager);
    expect(fetched.at(-1)).toBe("/admin?q=old&customers=100");
  });

  it("drops a search that Clear filters overtook", async () => {
    const { document, fire } = load("");
    const filter = document.querySelector("#filter");
    filter.entries = [["q", "Ada Ltd"]];
    let answer = (_reply: Response): void => {};
    const search = new Promise<Response>((resolve) => {
      answer = resolve;
    });
    const fetched: string[] = [];
    vi.stubGlobal("fetch", (url: string) => {
      fetched.push(url);
      return url === "/admin" ? Promise.resolve(new Response("<html></html>")) : search;
    });
    fire("#filter", "submit");
    filter.querySelector('[data-action="clear"]').listeners.get("click")?.({ preventDefault() {} });
    answer(new Response("<html></html>"));
    await vi.waitFor(() => expect(fetched).toEqual(["/admin?q=Ada+Ltd", "/admin"]));
    await vi.waitFor(() => expect(filter.getAttribute("aria-busy")).toBeNull());
  });

  function registryReply(
    counts: { customers: number; credentials: number; audits: number },
    options: {
      more?: { customers?: boolean; credentials?: boolean; audits?: boolean };
      filtered?: { customers?: boolean; credentials?: boolean; audits?: boolean };
    } = {},
  ): string {
    const more = options.more ?? {};
    const filtered = options.filtered ?? {};
    return `<div id="registry" data-customers="${counts.customers}" data-credentials="${counts.credentials}" data-audits="${counts.audits}" data-customers-more="${Boolean(more.customers)}" data-credentials-more="${Boolean(more.credentials)}" data-audits-more="${Boolean(more.audits)}" data-customers-filtered="${Boolean(filtered.customers)}" data-credentials-filtered="${Boolean(filtered.credentials)}" data-audits-filtered="${Boolean(filtered.audits)}"></div>`;
  }

  it("announces search, zero-result search, clear and refresh outcomes in #notice without moving focus", async () => {
    const replies = new Map<string, string>([
      [
        "/admin?q=Enterprise",
        registryReply(
          { customers: 100, credentials: 5, audits: 1 },
          {
            more: { customers: true },
            filtered: { customers: true, credentials: true, audits: true },
          },
        ),
      ],
      [
        "/admin?q=missing",
        registryReply(
          { customers: 0, credentials: 0, audits: 0 },
          { filtered: { customers: true, credentials: true, audits: true } },
        ),
      ],
      [
        "/admin",
        registryReply({ customers: 100, credentials: 5, audits: 1 }, { more: { customers: true } }),
      ],
    ]);
    let holdRefresh = false;
    let answerRefresh = (_reply: Response): void => {};
    const { document, focused, fire, shows } = load("", (url) => {
      if (holdRefresh) {
        return new Promise<Response>((resolve) => {
          answerRefresh = resolve;
        });
      }
      return new Response(replies.get(url) ?? "");
    });
    const notice = document.querySelector("#notice");
    const filter = document.querySelector("#filter");
    const clear = filter.querySelector('[data-action="clear"]');

    filter.entries = [["q", "Enterprise"]];
    fire("#filter", "submit");
    await shows("/admin?q=Enterprise");
    await vi.waitFor(() =>
      expect(notice.textContent).toBe(
        "Filters applied. Loaded rows: Customers: 100 matches (more available); Credentials: 5 matches; Signing audits: 1 match.",
      ),
    );
    expect(focused).toEqual([]);

    filter.entries = [["q", "missing"]];
    fire("#filter", "submit");
    await shows("/admin?q=missing");
    await vi.waitFor(() =>
      expect(notice.textContent).toBe("Filters applied. No matching records in loaded rows."),
    );
    expect(focused).toEqual([]);

    clear.listeners.get("click")?.({ preventDefault() {} });
    await shows("/admin");
    await vi.waitFor(() =>
      expect(notice.textContent).toBe(
        "Filters cleared. Loaded rows: Customers: 100 shown (more available); Credentials: 5 shown; Signing audits: 1 shown.",
      ),
    );
    expect(focused).toEqual([]);

    holdRefresh = true;
    fire("#refresh", "submit");
    expect(notice.textContent).toBe("");
    answerRefresh(new Response(replies.get("/admin")));
    await vi.waitFor(() =>
      expect(notice.textContent).toBe(
        "Records refreshed. Loaded rows: Customers: 100 shown (more available); Credentials: 5 shown; Signing audits: 1 shown.",
      ),
    );
    expect(focused).toEqual([]);
  });

  it("announces Filters cleared when Clear filters overtakes an in-flight search, and clears #notice on error", async () => {
    let fail = false;
    let answerSearch = (_reply: Response): void => {};
    const search = new Promise<Response>((resolve) => {
      answerSearch = resolve;
    });
    const { document, focused, fire } = load("", (url) => {
      if (fail) return Promise.reject(new Error("network down"));
      return url === "/admin"
        ? Promise.resolve(
            new Response(
              registryReply(
                { customers: 100, credentials: 5, audits: 1 },
                { more: { customers: true } },
              ),
            ),
          )
        : search;
    });
    const notice = document.querySelector("#notice");
    const filter = document.querySelector("#filter");
    const refresh = document.querySelector("#refresh");
    filter.entries = [["q", "Ada Ltd"]];
    fire("#filter", "submit");
    filter.querySelector('[data-action="clear"]').listeners.get("click")?.({ preventDefault() {} });
    answerSearch(
      new Response(
        registryReply(
          { customers: 1, credentials: 1, audits: 0 },
          { filtered: { customers: true, credentials: true, audits: true } },
        ),
      ),
    );
    await vi.waitFor(() =>
      expect(notice.textContent).toBe(
        "Filters cleared. Loaded rows: Customers: 100 shown (more available); Credentials: 5 shown; Signing audits: 1 shown.",
      ),
    );
    expect(focused).toEqual([]);

    fail = true;
    fire("#refresh", "submit");
    await vi.waitFor(() =>
      expect(refresh.querySelector('[role="alert"]').textContent).toContain(
        "No answer from the service",
      ),
    );
    expect(notice.textContent).toBe("");
    expect(focused).toEqual([]);
  });

  it("keeps paging focus, customer saved notice and revoke notice unchanged", async () => {
    const { document, focused, fire, shows } = load("?q=ada", (url) =>
      Promise.resolve(
        new Response(
          url.startsWith("/admin/api/")
            ? "{}"
            : registryReply({ customers: 1, credentials: 1, audits: 0 }),
        ),
      ),
    );
    const notice = document.querySelector("#notice");
    const revoke = document.querySelector("#revoke");
    revoke.dataset.path = "/admin/api/customers/1/revoke";
    revoke.dataset.target = "customer Ada Ltd";

    fire("#refresh", "submit");
    await vi.waitFor(() =>
      expect(notice.textContent).toBe(
        "Records refreshed. Loaded rows: Customers: 1 shown; Credentials: 1 shown; Signing audits: 0 shown.",
      ),
    );
    const beforePaging = notice.textContent;
    fire("#registry", "click", {
      closest: () => ({ dataset: { action: "page", table: "credentials", path: "/admin?q=ada" } }),
    });
    await shows("/admin?q=ada");
    await vi.waitFor(() => expect(focused).toEqual(["#credentials-title"]));
    expect(notice.textContent).toBe(beforePaging);

    fire("#customer", "submit");
    await vi.waitFor(() => expect(notice.textContent).toBe("Customer saved."));

    fire("#revoke", "submit");
    await vi.waitFor(() => expect(notice.textContent).toBe("Revoked: customer Ada Ltd."));
    expect(focused.at(-1)).toBe("#registry-heading");
  });
});

type CapturedQuery = {
  sql: string;
  values: unknown[];
  rowsRead: number;
  results: Record<string, unknown>[];
};

function recordRegistryBatch(): { database: D1Database; batches: CapturedQuery[][] } {
  const batches: CapturedQuery[][] = [];
  const tracked = new WeakMap<
    D1PreparedStatement,
    { raw: D1PreparedStatement; sql: string; values: unknown[] }
  >();
  const wrap = (raw: D1PreparedStatement, sql: string, values: unknown[]): D1PreparedStatement => {
    const proxy = forwardProxy(raw, {
      bind: (...bound: unknown[]) => wrap(raw.bind(...bound), sql, bound),
    });
    tracked.set(proxy, { raw, sql, values });
    return proxy;
  };
  const database = forwardProxy(env.REGISTRY, {
    prepare: (sql: string) => wrap(env.REGISTRY.prepare(sql), sql, []),
    batch: async (statements: D1PreparedStatement[]) => {
      const entries = statements.map((statement) => {
        const entry = tracked.get(statement);
        if (!entry) throw new Error("expected prepared statement from proxy");
        return entry;
      });
      const results = await env.REGISTRY.batch(entries.map((entry) => entry.raw));
      batches.push(
        entries.map((entry, index) => ({
          sql: entry.sql,
          values: entry.values,
          rowsRead: results[index]?.meta.rows_read ?? -1,
          results: (results[index]?.results ?? []) as Record<string, unknown>[],
        })),
      );
      return results;
    },
  });
  return { database, batches };
}

const BASE_USES = "(SELECT COUNT(*) FROM signing_audits sa WHERE sa.credential_id = sc.id)";
const BASE_ELIGIBLE =
  "sc.revoked_at IS NULL AND vc.revoked_at IS NULL AND (sc.expires_at IS NULL OR sc.expires_at > ?)";

async function runBaselineCredentials(
  filterSql: string,
  values: unknown[],
): Promise<{ rowsRead: number; correlatedSubqueries: number; results: Record<string, unknown>[] }> {
  const sql = `SELECT sc.rowid AS page_cursor, sc.id, vc.enterprise_name, vc.revoked_at AS customer_revoked_at, sc.created_at, sc.expires_at, sc.max_uses, sc.revoked_at, ${BASE_USES} AS uses FROM signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id WHERE sc.rowid < ? AND (${filterSql}) ORDER BY sc.rowid DESC LIMIT ?`;
  const [result, plan] = await env.REGISTRY.batch([
    env.REGISTRY.prepare(sql).bind(...values),
    env.REGISTRY.prepare(`EXPLAIN QUERY PLAN ${sql}`).bind(...values),
  ]);
  const details = (plan?.results ?? []).map((row) =>
    String((row as { detail?: unknown }).detail ?? ""),
  );
  return {
    rowsRead: result?.meta.rows_read ?? -1,
    correlatedSubqueries: details.filter((detail) => detail.includes("CORRELATED SCALAR SUBQUERY"))
      .length,
    results: (result?.results ?? []) as Record<string, unknown>[],
  };
}

it("records rows read on rare/absent searches and avoids duplicate signing counts on status filters", async () => {
  const count = "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?)";
  const pair =
    "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?), m(j) AS (SELECT 1 UNION ALL SELECT j + 1 FROM m WHERE j < ?)";
  const activeCount = 253;
  const usedUpCount = 2;
  const totalHistoryCredentials = activeCount + usedUpCount;
  const totalHistoryAudits = activeCount * 2 + usedUpCount * 20;
  await env.REGISTRY.batch([
    env.REGISTRY.prepare(
      `${count} INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at) SELECT 'hist-customer-' || i, 'History Enterprise ' || i || '.', 'Ada Example', 'hist' || i || '@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z' FROM n`,
    ).bind(totalHistoryCredentials),
    env.REGISTRY.prepare(
      `${count} INSERT INTO signing_credentials (id, customer_id, credential_digest, expires_at, max_uses, revoked_at) SELECT 'hist-credential-' || i, 'hist-customer-' || i, 'hist-digest-' || i, '2999-01-01T00:00:00.000Z', 20, NULL FROM n`,
    ).bind(totalHistoryCredentials),
    env.REGISTRY.prepare(
      `${pair} INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) SELECT 'hist-audit-' || i || '-' || j, 'hist-customer-' || i, 'hist-credential-' || i, 'History Enterprise ' || i || '.', 'Ada Example', 'hist' || i || '@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', CASE WHEN i = 1 AND j = 1 THEN 'rare-history-needle' ELSE 'hist-csr-' || i || '-' || j END, 'hist-art-' || i || '-' || j, 'chain', 'test', '2026-01-02T00:00:00.000Z' FROM n, m`,
    ).bind(activeCount, 2),
    env.REGISTRY.prepare(
      `${pair} INSERT INTO signing_audits (id, customer_id, credential_id, enterprise_name, contact_name, contact_email, verified_by, verified_at, csr_sha256, artifact_sha256, chain_fingerprint, chain_version, signed_at) SELECT 'hist-used-audit-' || (${activeCount} + i) || '-' || j, 'hist-customer-' || (${activeCount} + i), 'hist-credential-' || (${activeCount} + i), 'History Enterprise ' || (${activeCount} + i) || '.', 'Ada Example', 'hist' || (${activeCount} + i) || '@example.test', 'fixture-verifier', '2026-01-01T00:00:00.000Z', 'hist-used-csr-' || (${activeCount} + i) || '-' || j, 'hist-used-art-' || (${activeCount} + i) || '-' || j, 'chain', 'test', '2026-01-02T00:00:00.000Z' FROM n, m`,
    ).bind(usedUpCount, 20),
  ]);

  const { database, batches } = recordRegistryBatch();
  const fetchPage = async (query: string) => {
    const reply = await callAdmin(`/admin${query}`, undefined, { REGISTRY: database });
    expect(reply.status).toBe(200);
    const html = await reply.text();
    const batch = batches.at(-1) ?? [];
    const [customersQuery, credentialsQuery, auditsQuery] = batch;
    if (batch.length !== 3 || !customersQuery || !credentialsQuery || !auditsQuery)
      throw new Error("expected 3 registry batch statements");
    return { html, customersQuery, credentialsQuery, auditsQuery };
  };

  const rare = await fetchPage("?q=rare-history-needle");
  expect(rare.html).toContain("rare-history-needle");
  expect(rare.customersQuery.results).toEqual([]);
  expect(rare.credentialsQuery.results).toEqual([]);
  expect(rare.auditsQuery.results).toHaveLength(1);

  const absent = await fetchPage("?q=absent-history-needle");
  expect(absent.customersQuery.results).toEqual([]);
  expect(absent.credentialsQuery.results).toEqual([]);
  expect(absent.auditsQuery.results).toEqual([]);

  const active = await fetchPage("?credential_status=active");
  const usedUp = await fetchPage("?credential_status=used_up");

  const recordedRowsRead = {
    rare: {
      customers: rare.customersQuery.rowsRead,
      credentials: rare.credentialsQuery.rowsRead,
      audits: rare.auditsQuery.rowsRead,
    },
    absent: {
      customers: absent.customersQuery.rowsRead,
      credentials: absent.credentialsQuery.rowsRead,
      audits: absent.auditsQuery.rowsRead,
    },
    active: active.credentialsQuery.rowsRead,
    used_up: usedUp.credentialsQuery.rowsRead,
  };
  for (const rowsRead of [
    recordedRowsRead.rare.customers,
    recordedRowsRead.rare.credentials,
    recordedRowsRead.rare.audits,
    recordedRowsRead.absent.customers,
    recordedRowsRead.absent.credentials,
    recordedRowsRead.absent.audits,
    recordedRowsRead.active,
    recordedRowsRead.used_up,
  ]) {
    expect(rowsRead).toBeGreaterThanOrEqual(0);
  }
  expect(recordedRowsRead.rare.audits).toBeGreaterThanOrEqual(totalHistoryAudits + 1);
  expect(recordedRowsRead.absent.audits).toBeGreaterThanOrEqual(totalHistoryAudits + 1);

  const baselineActive = await runBaselineCredentials(
    `${BASE_ELIGIBLE} AND (sc.max_uses IS NULL OR ${BASE_USES} < sc.max_uses)`,
    active.credentialsQuery.values,
  );
  const baselineUsedUp = await runBaselineCredentials(
    `${BASE_ELIGIBLE} AND ${BASE_USES} >= sc.max_uses`,
    usedUp.credentialsQuery.values,
  );

  expect(active.credentialsQuery.results).toEqual(baselineActive.results);
  expect(usedUp.credentialsQuery.results).toEqual(baselineUsedUp.results);
  expect(recordedRowsRead.active).toBeLessThan(baselineActive.rowsRead);
  expect(recordedRowsRead.used_up).toBeLessThan(baselineUsedUp.rowsRead);
  // Early termination: active page 1 stops at LIMIT 101 without scanning all 255 history rows.
  expect(recordedRowsRead.active).toBeLessThan(totalHistoryCredentials * 2 + totalHistoryAudits);

  for (const [actual, baseline] of [
    [active.credentialsQuery, baselineActive],
    [usedUp.credentialsQuery, baselineUsedUp],
  ] as const) {
    const plan = await env.REGISTRY.prepare(`EXPLAIN QUERY PLAN ${actual.sql}`)
      .bind(...actual.values)
      .all();
    const rows = plan.results as { id?: number; parent?: number; detail?: string }[];
    expect(rows.some((row) => (row.detail ?? "").includes("TEMP B-TREE"))).toBe(false);
    const auditPlan = rows.filter((row) => (row.detail ?? "").includes("signing_audits"));
    expect(auditPlan).toHaveLength(1);
    expect(auditPlan[0]?.parent).toBe(0);
    expect(baseline.correlatedSubqueries).toBe(2);
  }

  // Cursor pagination and substring matching with status filters remain identical.
  const olderActivePath = path(active.html, "Show older credentials");
  expect(olderActivePath).toContain("credential_status=active");
  const activePage2 = await fetchPage(olderActivePath.slice("/admin".length));
  const baselineActivePage2 = await runBaselineCredentials(
    `${BASE_ELIGIBLE} AND (sc.max_uses IS NULL OR ${BASE_USES} < sc.max_uses)`,
    activePage2.credentialsQuery.values,
  );
  expect(activePage2.credentialsQuery.results).toEqual(baselineActivePage2.results);
  expect(activePage2.credentialsQuery.rowsRead).toBeLessThan(baselineActivePage2.rowsRead);
  expect(path(activePage2.html, "Show older credentials")).toContain("credential_status=active");

  const searchPredicate =
    "(instr(lower(sc.id), lower(?)) > 0 OR instr(lower(vc.enterprise_name), lower(?)) > 0)";
  const activeSearch = await fetchPage("?q=HIST-CREDENTIAL-25&credential_status=active");
  const baselineActiveSearch = await runBaselineCredentials(
    `${searchPredicate} AND ${BASE_ELIGIBLE} AND (sc.max_uses IS NULL OR ${BASE_USES} < sc.max_uses)`,
    activeSearch.credentialsQuery.values,
  );
  expect(activeSearch.credentialsQuery.results).toEqual(baselineActiveSearch.results);
  expect(activeSearch.credentialsQuery.rowsRead).toBeLessThan(baselineActiveSearch.rowsRead);

  const usedUpSearch = await fetchPage("?q=HIST-CREDENTIAL-25&credential_status=used_up");
  const baselineUsedUpSearch = await runBaselineCredentials(
    `${searchPredicate} AND ${BASE_ELIGIBLE} AND ${BASE_USES} >= sc.max_uses`,
    usedUpSearch.credentialsQuery.values,
  );
  expect(usedUpSearch.credentialsQuery.results).toEqual(baselineUsedUpSearch.results);
  expect(usedUpSearch.credentialsQuery.rowsRead).toBeLessThan(baselineUsedUpSearch.rowsRead);
});
