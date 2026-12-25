import { adminClient, submitOnce } from "./admin-client";
import { escapeXml } from "./escape";
import type { CertificateHealth } from "./index";
import {
  type Condition,
  type Cursors,
  type Page,
  pageStatement,
  parseTrail,
  type RegistryTable,
  toPage,
} from "./registry";

type CustomerRow = {
  id: string;
  enterprise_name: string;
  contact_name: string;
  contact_email: string;
  eligibility_category: string;
  verification_notes: string;
  verified_by: string;
  verified_at: string;
  revoked_at: string | null;
};
type CredentialRow = {
  id: string;
  enterprise_name: string;
  customer_revoked_at: string | null;
  created_at: string;
  expires_at: string | null;
  max_uses: number | null;
  revoked_at: string | null;
  uses: number;
};
type AuditRow = {
  signed_at: string;
  enterprise_name: string;
  contact_name: string;
  verified_by: string;
  credential_id: string;
  csr_sha256: string;
  artifact_sha256: string;
};
type Registry = {
  customers: Page<CustomerRow>;
  credentials: Page<CredentialRow>;
  audits: Page<AuditRow>;
};

const USES = "(SELECT COUNT(*) FROM signing_audits sa WHERE sa.credential_id = sc.id)";
const COUNTED_USES = "COUNT(sa.credential_id)";
const NOT_REVOKED = "sc.revoked_at IS NULL AND vc.revoked_at IS NULL";
const NOT_EXPIRED = "(sc.expires_at IS NULL OR sc.expires_at > ?)";

const CUSTOMER_STATUSES = {
  active: { label: "Active", sql: "revoked_at IS NULL" },
  revoked: { label: "Revoked", sql: "revoked_at IS NOT NULL" },
};
/** Each filter matches `credentialStatus`. A `?` in `sql` is `now`; `having` filters grouped `uses`. */
const CREDENTIAL_STATUSES = {
  active: {
    label: "Active",
    sql: `${NOT_REVOKED} AND ${NOT_EXPIRED}`,
    having: `sc.max_uses IS NULL OR ${COUNTED_USES} < sc.max_uses`,
  },
  revoked: { label: "Revoked", sql: "sc.revoked_at IS NOT NULL" },
  customer_revoked: {
    label: "Customer revoked",
    sql: "sc.revoked_at IS NULL AND vc.revoked_at IS NOT NULL",
  },
  expired: { label: "Expired", sql: `${NOT_REVOKED} AND sc.expires_at <= ?` },
  used_up: {
    label: "Used up",
    sql: `${NOT_REVOKED} AND ${NOT_EXPIRED} AND sc.max_uses IS NOT NULL`,
    having: `${COUNTED_USES} >= sc.max_uses`,
  },
} satisfies Record<string, { label: string; sql: string; having?: string }>;
type CustomerStatus = keyof typeof CUSTOMER_STATUSES;
type CredentialStatus = keyof typeof CREDENTIAL_STATUSES;

type View = {
  cursors: Cursors;
  /** Empty for no search. */
  search: string;
  customerStatus: CustomerStatus | null;
  credentialStatus: CredentialStatus | null;
};

/** What the query of an admin page asks for, or the reason it cannot be answered. */
export function parseView(query: URLSearchParams): View | string {
  const cursors = { customers: 0, credentials: 0, audits: 0 };
  for (const name of ["customers", "credentials", "audits"] as const) {
    const cursor = parseTrail(query.get(name));
    if (cursor === null) return `${name} must be a next_cursor value from an earlier page.`;
    cursors[name] = cursor;
  }
  const customerStatus = query.get("customer_status") || null;
  if (customerStatus !== null && !Object.hasOwn(CUSTOMER_STATUSES, customerStatus))
    return `customer_status must be one of: ${Object.keys(CUSTOMER_STATUSES).join(", ")}.`;
  const credentialStatus = query.get("credential_status") || null;
  if (credentialStatus !== null && !Object.hasOwn(CREDENTIAL_STATUSES, credentialStatus))
    return `credential_status must be one of: ${Object.keys(CREDENTIAL_STATUSES).join(", ")}.`;
  return {
    cursors,
    search: query.get("q")?.trim() ?? "",
    customerStatus: customerStatus as CustomerStatus | null,
    credentialStatus: credentialStatus as CredentialStatus | null,
  };
}

/** Rows that contain the search in any of the columns, ignoring the case of ASCII letters. */
function searched(search: string, columns: string[]): Condition[] {
  if (!search) return [];
  const sql = columns.map((column) => `instr(lower(${column}), lower(?)) > 0`).join(" OR ");
  return [{ sql, values: columns.map(() => search) }];
}

/** Read one page of each table. Credential digests are never selected. */
export async function readRegistry(
  database: D1Database,
  { cursors, search, customerStatus, credentialStatus }: View,
  now: string,
): Promise<Registry> {
  const customerWhere = searched(search, [
    "id",
    "enterprise_name",
    "contact_name",
    "contact_email",
    "verified_by",
  ]);
  if (customerStatus)
    customerWhere.push({ sql: CUSTOMER_STATUSES[customerStatus].sql, values: [] });
  const deferCustomer = credentialStatus === "used_up" && !search;
  const credentialWhere: Condition[] = deferCustomer
    ? [
        {
          sql: `sc.revoked_at IS NULL AND ${NOT_EXPIRED} AND sc.max_uses IS NOT NULL`,
          values: [now],
        },
      ]
    : searched(search, ["sc.id", "vc.enterprise_name"]);
  const credentialHaving: Condition[] = [];
  if (credentialStatus) {
    const status: { sql: string; having?: string } = CREDENTIAL_STATUSES[credentialStatus];
    if (!deferCustomer) {
      credentialWhere.push({ sql: status.sql, values: status.sql.includes("?") ? [now] : [] });
    }
    if (status.having) credentialHaving.push({ sql: status.having, values: [] });
  }
  if (deferCustomer) {
    credentialHaving.push({
      sql: "EXISTS (SELECT 1 FROM verified_customers vc WHERE vc.id = sc.customer_id AND vc.revoked_at IS NULL)",
      values: [],
    });
  }
  const countUses = credentialHaving.length > 0;
  const credentialColumns = deferCustomer
    ? `sc.id, (SELECT vc.enterprise_name FROM verified_customers vc WHERE vc.id = sc.customer_id) AS enterprise_name, NULL AS customer_revoked_at, sc.created_at, sc.expires_at, sc.max_uses, sc.revoked_at, ${COUNTED_USES} AS uses`
    : `sc.id, vc.enterprise_name, vc.revoked_at AS customer_revoked_at, sc.created_at, sc.expires_at, sc.max_uses, sc.revoked_at, ${countUses ? COUNTED_USES : USES} AS uses`;
  const credentialFrom = deferCustomer
    ? "signing_credentials sc LEFT JOIN signing_audits sa ON sa.credential_id = sc.id"
    : `signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id${countUses ? " LEFT JOIN signing_audits sa ON sa.credential_id = sc.id" : ""}`;
  const [customers, credentials, audits] = await database.batch([
    pageStatement(
      database,
      {
        columns:
          "id, enterprise_name, contact_name, contact_email, eligibility_category, verification_notes, verified_by, verified_at, revoked_at",
        from: "verified_customers",
        rowid: "rowid",
        where: customerWhere,
      },
      cursors.customers,
    ),
    pageStatement(
      database,
      {
        columns: credentialColumns,
        from: credentialFrom,
        rowid: "sc.rowid",
        where: credentialWhere,
        ...(countUses ? { groupBy: "sc.rowid", having: credentialHaving } : {}),
      },
      cursors.credentials,
    ),
    pageStatement(
      database,
      {
        columns:
          "signed_at, enterprise_name, contact_name, verified_by, credential_id, csr_sha256, artifact_sha256",
        from: "signing_audits",
        rowid: "rowid",
        where: searched(search, [
          "enterprise_name",
          "contact_name",
          "verified_by",
          "credential_id",
          "csr_sha256",
          "artifact_sha256",
        ]),
      },
      cursors.audits,
    ),
  ]);
  return {
    customers: toPage(customers),
    credentials: toPage(credentials),
    audits: toPage(audits),
  };
}

const CATEGORY_LABELS: Record<string, string> = {
  enterprise: "Commercial enterprise",
  education: "Educational institution",
  government: "Government agency",
};

/** SQLite's own timestamps and ISO ones, to the minute. Both are UTC. */
function time(value: string): string {
  return escapeXml(`${value.slice(0, 16).replace("T", " ")} UTC`);
}

function credentialStatus(credential: CredentialRow, now: string): CredentialStatus {
  if (credential.revoked_at) return "revoked";
  if (credential.customer_revoked_at) return "customer_revoked";
  if (credential.expires_at !== null && credential.expires_at <= now) return "expired";
  if (credential.max_uses !== null && credential.uses >= credential.max_uses) return "used_up";
  return "active";
}

/** The label carries the meaning; the colour only helps the eye. */
function badge(status: CredentialStatus): string {
  return `<span class="status status-${status}">${CREDENTIAL_STATUSES[status].label}</span>`;
}

function revokeButton(path: string, name: string, effect: string): string {
  return `<button type="button" class="danger" data-action="revoke" data-path="${escapeXml(path)}" data-name="${escapeXml(name)}" data-effect="${escapeXml(effect)}" aria-label="${escapeXml(`Revoke ${name}`)}">Revoke</button>`;
}

function customerRow(customer: CustomerRow): string {
  const name = customer.enterprise_name;
  const path = `/admin/api/customers/${customer.id}`;
  const actions = customer.revoked_at
    ? ""
    : `<button type="button" data-action="issue" data-path="${escapeXml(`${path}/credentials`)}" data-name="${escapeXml(name)}" aria-label="${escapeXml(`Issue credential for ${name}`)}">Issue credential</button> ${revokeButton(`${path}/revoke`, `customer ${name}`, "Every credential of this customer stops signing. This cannot be undone.")}`;
  return `<tr><th scope="row">${escapeXml(name)}</th><td>${escapeXml(customer.contact_name)}<br>${escapeXml(customer.contact_email)}</td><td>${escapeXml(CATEGORY_LABELS[customer.eligibility_category] ?? customer.eligibility_category)}</td><td>${escapeXml(customer.verification_notes)}</td><td>${escapeXml(customer.verified_by)}<br>${time(customer.verified_at)}</td><td>${customer.revoked_at ? `${badge("revoked")} ${time(customer.revoked_at)}` : badge("active")}</td><td>${actions}</td></tr>`;
}

function credentialRow(credential: CredentialRow, now: string): string {
  const name = `credential ${credential.id} of ${credential.enterprise_name}`;
  const uses =
    credential.max_uses === null
      ? `${credential.uses}, no limit`
      : `${credential.uses} of ${credential.max_uses}`;
  const actions = credential.revoked_at
    ? ""
    : revokeButton(
        `/admin/api/credentials/${credential.id}/revoke`,
        name,
        "It stops signing at once. This cannot be undone.",
      );
  return `<tr><th scope="row"><code>${escapeXml(credential.id)}</code></th><td>${escapeXml(credential.enterprise_name)}</td><td>${time(credential.created_at)}</td><td>${credential.expires_at ? time(credential.expires_at) : "Never"}</td><td>${uses}</td><td>${badge(credentialStatus(credential, now))}</td><td>${actions}</td></tr>`;
}

function auditRow(audit: AuditRow): string {
  return `<tr><th scope="row">${time(audit.signed_at)}</th><td>${escapeXml(audit.enterprise_name)}<br>${escapeXml(audit.contact_name)}</td><td>${escapeXml(audit.verified_by)}</td><td><code>${escapeXml(audit.credential_id)}</code></td><td><code>${escapeXml(audit.csr_sha256)}</code></td><td><code>${escapeXml(audit.artifact_sha256)}</code></td></tr>`;
}

/** A table that scrolls inside its own region, so the page never scrolls sideways. */
function table(
  id: string,
  title: string,
  columns: string[],
  rows: string[],
  filtered: boolean,
  cue = "",
): string {
  const body = rows.length
    ? rows.join("")
    : `<tr><td colspan="${columns.length}">${filtered ? "No matching records." : "None yet."}</td></tr>`;
  const cueLine = cue ? `<p class="table-cue">${cue}</p>` : "";
  return `<h3 id="${id}" tabindex="-1">${title}</h3>${cueLine}<div class="scroll" role="region" aria-labelledby="${id}" tabindex="0"><table aria-labelledby="${id}"><thead><tr>${columns.map((column) => `<th scope="col">${column}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/** Buttons that move one table to its newest, previous or next older page and leave the others. */
function pager(name: RegistryTable, next: string | null, view: URLSearchParams): string {
  const trail = view.get(name)?.split(",") ?? [];
  const button = (label: string, cursors: string[]): string => {
    const target = new URLSearchParams(view);
    if (cursors.length === 0) target.delete(name);
    else target.set(name, cursors.join(","));
    return `<button type="button" data-action="page" data-table="${name}" data-path="${escapeXml(`/admin?${target}`)}">${label}</button> `;
  };
  const back = trail.length
    ? button(`Show newest ${name}`, []) + button(`Show newer ${name}`, trail.slice(0, -1))
    : "";
  return back + (next === null ? "" : button(`Show older ${name}`, [...trail, next]));
}

function tableCue(count: number, more: boolean, filtered: boolean): string {
  if (filtered) {
    if (count === 0) return "No matches in loaded rows";
    const matchWord = count === 1 ? "match" : "matches";
    return `${count} ${matchWord} in loaded rows${more ? " (more available)" : ""}`;
  }
  return `${count} shown in loaded rows, not filtered${more ? " (more available)" : ""}`;
}

function registryAttributes(
  { customers, credentials, audits }: Registry,
  { search, customerStatus, credentialStatus }: View,
): string {
  const attributes: [string, string][] = [
    ["data-customers", String(customers.items.length)],
    ["data-credentials", String(credentials.items.length)],
    ["data-audits", String(audits.items.length)],
    ["data-customers-more", String(customers.next_cursor !== null)],
    ["data-credentials-more", String(credentials.next_cursor !== null)],
    ["data-audits-more", String(audits.next_cursor !== null)],
    ["data-customers-filtered", String(Boolean(search || customerStatus))],
    ["data-credentials-filtered", String(Boolean(search || credentialStatus))],
    ["data-audits-filtered", String(Boolean(search))],
  ];
  return attributes.map(([name, value]) => `${name}="${value}"`).join(" ");
}

function registryTables(
  { customers, credentials, audits }: Registry,
  view: URLSearchParams,
  { search, customerStatus, credentialStatus: wanted }: View,
  now: string,
): string {
  const customersFiltered = Boolean(search || customerStatus);
  const credentialsFiltered = Boolean(search || wanted);
  const auditsFiltered = Boolean(search);
  const anyFilter = customersFiltered || credentialsFiltered || auditsFiltered;
  const cues = anyFilter
    ? [
        {
          id: "customers-title",
          title: "Customers",
          text: tableCue(customers.items.length, customers.next_cursor !== null, customersFiltered),
        },
        {
          id: "credentials-title",
          title: "Credentials",
          text: tableCue(
            credentials.items.length,
            credentials.next_cursor !== null,
            credentialsFiltered,
          ),
        },
        {
          id: "audits-title",
          title: "Signing audits",
          text: tableCue(audits.items.length, audits.next_cursor !== null, auditsFiltered),
        },
      ]
    : [];
  const cueNav = anyFilter
    ? `<nav class="match-cues" aria-label="Loaded row matches">${cues
        .map((cue) => `<span><a href="#${cue.id}">${cue.title}</a>: ${cue.text}</span>`)
        .join(" ")}</nav>`
    : "";
  return [
    cueNav,
    table(
      "customers-title",
      "Customers",
      ["Enterprise", "Contact", "Category", "Notes", "Verified", "Status", "Actions"],
      customers.items.map(customerRow),
      customersFiltered,
      cues[0]?.text ?? "",
    ),
    pager("customers", customers.next_cursor, view),
    table(
      "credentials-title",
      "Credentials",
      ["Credential", "Customer", "Issued", "Expires", "Uses", "Status", "Actions"],
      credentials.items.map((credential) => credentialRow(credential, now)),
      credentialsFiltered,
      cues[1]?.text ?? "",
    ),
    pager("credentials", credentials.next_cursor, view),
    table(
      "audits-title",
      "Signing audits",
      ["Signed", "Customer", "Verified by", "Credential", "Request SHA-256", "Signed file SHA-256"],
      audits.items.map(auditRow),
      auditsFiltered,
      cues[2]?.text ?? "",
    ),
    pager("audits", audits.next_cursor, view),
  ].join("");
}

const STYLE = `*{box-sizing:border-box}
body{font-family:system-ui,sans-serif;max-width:80rem;margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}
section,main>details,main>form{margin-block:2rem}
.jump{margin-block:1rem}
details>summary{cursor:pointer;font-size:1.5rem;font-weight:700}
details>summary h2{display:inline;font:inherit;margin:0}
details>form{margin-top:1rem}
label{display:block;margin-top:.75rem}
input,select,textarea{display:block;font:inherit;margin-top:.25rem;padding:.5rem;width:100%;max-width:30rem}
#filter{display:flex;flex-wrap:wrap;gap:.75rem;align-items:end}
#filter .field{flex:1 1 12rem;min-width:0}
#filter input,#filter select{max-width:none}
#filter [role=alert]{flex-basis:100%;margin:0}
.match-cues{display:flex;flex-wrap:wrap;gap:.5rem 1rem;margin-block:.75rem}
.table-cue{margin-top:.25rem}
button{font:inherit;margin-top:.75rem;padding:.5rem 1rem}
button[aria-disabled=true],body:has(#filter[aria-busy=true]) button[data-action=page]{cursor:progress;opacity:.6}
.scroll{overflow-x:auto}
.scroll button{margin:.125rem 0;padding:.25rem .5rem;white-space:nowrap}
table{border-collapse:collapse;overflow-wrap:normal}
th,td{border-bottom:1px solid #8888;padding:.5rem;text-align:left;vertical-align:top}
tbody th{font-weight:inherit}
dialog{max-width:calc(100vw - 1rem);width:32rem}
article{border:2px solid;margin-block:1rem;padding:1rem}
article code{display:block;user-select:all}
[role=alert]{color:#b00020;font-weight:600}
button.danger{background:#b00020;border:2px solid #5c0011;color:#fff;font-weight:700}
button.danger::before{content:"⚠ "}
.status{border:1px solid;border-radius:1rem;display:inline-block;font-weight:600;padding:0 .5rem;white-space:nowrap}
.status-active{color:#1b5e20}
.status-revoked,.status-customer_revoked{color:#b00020}
.status-expired,.status-used_up{color:#7a4b00}
#new-credentials-section:not(:has(article)){display:none}`;

function statusFilter(
  name: string,
  label: string,
  statuses: Record<string, { label: string }>,
  chosen: string | null,
): string {
  const options = Object.entries(statuses).map(
    ([value, status]) =>
      `<option value="${value}"${value === chosen ? " selected" : ""}>${status.label}</option>`,
  );
  return `<label for="${name}">${label}</label><select id="${name}" name="${name}"><option value="">Any</option>${options.join("")}</select>`;
}

/** Serve a client function as source. A bundler may wrap inner functions in its own name helper,
 * which exists only in the Worker, so the page defines a harmless one. */
function clientScript(): string {
  const source = `(${adminClient.toString()})(${submitOnce.toString()});`;
  const helpers = [...new Set(source.match(/\b__name\d*\b/g) ?? [])];
  return `${helpers.map((helper) => `const ${helper}=(value)=>value;`).join("")}${source}`;
}

/** The admin page. Stored values reach it only through `escapeXml`. */
const CERTIFICATE_STATES: Record<CertificateHealth, string> = {
  healthy: "healthy, with more than 30 days left",
  warning: "warning, it expires within 30 days",
  expired: "expired",
  missing: "missing",
  invalid: "invalid",
};

function serviceSection(service: { certificate: CertificateHealth; backups: boolean }): string {
  const backup = service.backups
    ? '<form id="backup"><p>Backups are configured.</p><button type="submit" data-busy="Backing up...">Back up now</button><p role="alert"></p><p role="status"></p></form>'
    : "<p>Backups are not configured.</p>";
  return `<section aria-labelledby="service-title"><h2 id="service-title">Service</h2><p>Vendor certificate: ${CERTIFICATE_STATES[service.certificate]}. This checks its dates only, not whether signing works.</p>${backup}</section>`;
}

export function adminPage(
  registry: Registry,
  query: URLSearchParams,
  view: View,
  now: string,
  service: { certificate: CertificateHealth; backups: boolean },
): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BrewMDM vendor signing</title><style>${STYLE}</style></head><body><main><h1>Vendor signing registry</h1>
<p class="jump"><a href="#registry-heading">Jump to registry and search</a></p>
${serviceSection(service)}
<section id="new-credentials-section" aria-labelledby="new-credentials-title"><h2 id="new-credentials-title">New credentials</h2><p>A new credential is shown here once, until you dismiss it. Store it before you dismiss it or leave this page.</p><div id="new-credentials"></div></section>
<template id="credential-card"><article><h3 tabindex="-1"></h3><code></code><button type="button" data-action="copy">Copy credential</button> <button type="button" data-action="dismiss">Dismiss</button><p role="status"></p></article></template>
<details><summary><h2>Verify customer</h2></summary><form id="customer">
<label for="enterprise_name">Enterprise name</label><input id="enterprise_name" name="enterprise_name" maxlength="512" required>
<label for="contact_name">Named contact</label><input id="contact_name" name="contact_name" maxlength="512" required>
<label for="contact_email">Contact email</label><input id="contact_email" name="contact_email" type="email" maxlength="512" required>
<label for="eligibility_category">Eligibility category</label><select id="eligibility_category" name="eligibility_category" required>${Object.entries(
    CATEGORY_LABELS,
  )
    .map(([value, label]) => `<option value="${value}">${label}</option>`)
    .join("")}</select>
<label for="verification_notes">Verification notes (optional)</label><textarea id="verification_notes" name="verification_notes" maxlength="2000"></textarea>
<label for="verified_by">Verified by</label><input id="verified_by" name="verified_by" maxlength="512" required>
<button type="submit" data-busy="Saving...">Save verification</button><p role="alert"></p></form></details>
<section aria-labelledby="registry-heading"><h2 id="registry-heading" tabindex="-1">Registry</h2><p id="notice" role="status"></p>
<form id="filter" method="get" action="/admin">
<div class="field"><label for="q">Search the registry</label><input id="q" name="q" type="search" maxlength="512" value="${escapeXml(view.search)}"></div>
<div class="field">${statusFilter("customer_status", "Customer status", CUSTOMER_STATUSES, view.customerStatus)}</div>
<div class="field">${statusFilter("credential_status", "Credential status", CREDENTIAL_STATUSES, view.credentialStatus)}</div>
<button type="submit" data-busy="Searching...">Search</button> <a href="/admin" data-action="clear">Clear filters</a><p role="alert"></p></form>
<form id="refresh"><button type="submit" data-busy="Refreshing...">Refresh records</button> <a href="/admin/api/export" download="vendor-signing-registry.json">Export JSON</a><p role="alert"></p></form>
<div id="registry" ${registryAttributes(registry, view)}>${registryTables(registry, query, view, now)}</div></section>
<dialog id="issue-dialog" aria-labelledby="issue-title"><form id="issue"><h2 id="issue-title">Issue a credential for <span data-name></span></h2>
<label for="expires_in_days">Days until it expires (1 to 365)</label><input id="expires_in_days" name="expires_in_days" type="number" min="1" max="365" value="365" required>
<label for="max_uses">Maximum signings, 1 to 1000 (optional)</label><input id="max_uses" name="max_uses" type="number" min="1" max="1000">
<button type="submit" data-busy="Issuing...">Issue credential</button> <button type="button" data-action="cancel">Cancel</button><p role="alert"></p></form></dialog>
<dialog id="revoke-dialog" aria-labelledby="revoke-title" aria-describedby="revoke-effect"><form id="revoke"><h2 id="revoke-title">Revoke <span data-name></span>?</h2><p id="revoke-effect"></p>
<button type="button" data-action="cancel">Cancel</button> <button type="submit" class="danger" data-busy="Revoking...">Revoke</button><p role="alert"></p></form></dialog>
</main><script>${clientScript()}</script></body></html>`;
}
