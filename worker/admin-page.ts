import { adminClient, submitOnce } from "./admin-client";
import { escapeXml } from "./escape";
import { type Cursors, type Page, pageStatement, type RegistryTable, toPage } from "./registry";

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

/** Read one page of each table. Credential digests are never selected. */
export async function readRegistry(database: D1Database, cursors: Cursors): Promise<Registry> {
  const [customers, credentials, audits] = await database.batch([
    pageStatement(
      database,
      {
        columns:
          "id, enterprise_name, contact_name, contact_email, eligibility_category, verification_notes, verified_by, verified_at, revoked_at",
        from: "verified_customers",
        rowid: "rowid",
      },
      cursors.customers,
    ),
    pageStatement(
      database,
      {
        columns:
          "sc.id, vc.enterprise_name, vc.revoked_at AS customer_revoked_at, sc.created_at, sc.expires_at, sc.max_uses, sc.revoked_at, (SELECT COUNT(*) FROM signing_audits sa WHERE sa.credential_id = sc.id) AS uses",
        from: "signing_credentials sc JOIN verified_customers vc ON vc.id = sc.customer_id",
        rowid: "sc.rowid",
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

function credentialStatus(credential: CredentialRow, now: string): string {
  if (credential.revoked_at) return "Revoked";
  if (credential.customer_revoked_at) return "Customer revoked";
  if (credential.expires_at !== null && credential.expires_at <= now) return "Expired";
  if (credential.max_uses !== null && credential.uses >= credential.max_uses) return "Used up";
  return "Active";
}

function revokeButton(path: string, name: string, effect: string): string {
  return `<button type="button" data-action="revoke" data-path="${escapeXml(path)}" data-name="${escapeXml(name)}" data-effect="${escapeXml(effect)}" aria-label="${escapeXml(`Revoke ${name}`)}">Revoke</button>`;
}

function customerRow(customer: CustomerRow): string {
  const name = customer.enterprise_name;
  const path = `/admin/api/customers/${customer.id}`;
  const actions = customer.revoked_at
    ? ""
    : `<button type="button" data-action="issue" data-path="${escapeXml(`${path}/credentials`)}" data-name="${escapeXml(name)}" aria-label="${escapeXml(`Issue a credential for ${name}`)}">Issue credential</button> ${revokeButton(`${path}/revoke`, `customer ${name}`, "Every credential of this customer stops signing. This cannot be undone.")}`;
  return `<tr><th scope="row">${escapeXml(name)}</th><td>${escapeXml(customer.contact_name)}<br>${escapeXml(customer.contact_email)}</td><td>${escapeXml(CATEGORY_LABELS[customer.eligibility_category] ?? customer.eligibility_category)}</td><td>${escapeXml(customer.verification_notes)}</td><td>${escapeXml(customer.verified_by)}<br>${time(customer.verified_at)}</td><td>${customer.revoked_at ? `Revoked ${time(customer.revoked_at)}` : "Active"}</td><td>${actions}</td></tr>`;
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
  return `<tr><th scope="row"><code>${escapeXml(credential.id)}</code></th><td>${escapeXml(credential.enterprise_name)}</td><td>${time(credential.created_at)}</td><td>${credential.expires_at ? time(credential.expires_at) : "Never"}</td><td>${uses}</td><td>${credentialStatus(credential, now)}</td><td>${actions}</td></tr>`;
}

function auditRow(audit: AuditRow): string {
  return `<tr><th scope="row">${time(audit.signed_at)}</th><td>${escapeXml(audit.enterprise_name)}<br>${escapeXml(audit.contact_name)}</td><td>${escapeXml(audit.verified_by)}</td><td><code>${escapeXml(audit.credential_id)}</code></td><td><code>${escapeXml(audit.csr_sha256)}</code></td><td><code>${escapeXml(audit.artifact_sha256)}</code></td></tr>`;
}

/** A table that scrolls inside its own region, so the page never scrolls sideways. */
function table(id: string, title: string, columns: string[], rows: string[]): string {
  const body = rows.length
    ? rows.join("")
    : `<tr><td colspan="${columns.length}">None yet.</td></tr>`;
  return `<h3 id="${id}">${title}</h3><div class="scroll" role="region" aria-labelledby="${id}" tabindex="0"><table aria-labelledby="${id}"><thead><tr>${columns.map((column) => `<th scope="col">${column}</th>`).join("")}</tr></thead><tbody>${body}</tbody></table></div>`;
}

/** Buttons that move one table to its newest or next older page and leave the others where they are. */
function pager(name: RegistryTable, next: string | null, view: URLSearchParams): string {
  const button = (label: string, cursor: string | null): string => {
    const target = new URLSearchParams(view);
    if (cursor === null) target.delete(name);
    else target.set(name, cursor);
    return `<button type="button" data-action="page" data-path="${escapeXml(`/admin?${target}`)}">${label}</button> `;
  };
  const newest = view.has(name) ? button(`Show newest ${name}`, null) : "";
  return newest + (next === null ? "" : button(`Show older ${name}`, next));
}

function registryTables(
  { customers, credentials, audits }: Registry,
  view: URLSearchParams,
  now: string,
): string {
  return [
    table(
      "customers-title",
      "Customers",
      ["Enterprise", "Contact", "Category", "Notes", "Verified", "Status", "Actions"],
      customers.items.map(customerRow),
    ),
    pager("customers", customers.next_cursor, view),
    table(
      "credentials-title",
      "Credentials",
      ["Credential", "Customer", "Issued", "Expires", "Uses", "Status", "Actions"],
      credentials.items.map((credential) => credentialRow(credential, now)),
    ),
    pager("credentials", credentials.next_cursor, view),
    table(
      "audits-title",
      "Signing audits",
      ["Signed", "Customer", "Verified by", "Credential", "Request SHA-256", "Signed file SHA-256"],
      audits.items.map(auditRow),
    ),
    pager("audits", audits.next_cursor, view),
  ].join("");
}

const STYLE = `*{box-sizing:border-box}
body{font-family:system-ui,sans-serif;max-width:80rem;margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}
section,main>form{margin-block:2rem}
label{display:block;margin-top:.75rem}
input,select,textarea{display:block;font:inherit;margin-top:.25rem;padding:.5rem;width:100%;max-width:30rem}
button{font:inherit;margin-top:.75rem;padding:.5rem 1rem}
button[aria-disabled=true]{cursor:progress;opacity:.6}
.scroll{overflow-x:auto}
.scroll button{margin:.125rem 0;padding:.25rem .5rem;white-space:nowrap}
table{border-collapse:collapse;overflow-wrap:normal}
th,td{border-bottom:1px solid #8888;padding:.5rem;text-align:left;vertical-align:top}
tbody th{font-weight:inherit}
dialog{max-width:calc(100vw - 1rem);width:32rem}
article{border:2px solid;margin-block:1rem;padding:1rem}
article code{display:block;user-select:all}
[role=alert]{color:#b00020;font-weight:600}`;

/** Serve a client function as source. A bundler may wrap inner functions in its own name helper,
 * which exists only in the Worker, so the page defines a harmless one. */
function clientScript(): string {
  const source = `(${adminClient.toString()})(${submitOnce.toString()});`;
  const helpers = [...new Set(source.match(/\b__name\d*\b/g) ?? [])];
  return `${helpers.map((helper) => `const ${helper}=(value)=>value;`).join("")}${source}`;
}

/** The admin page. Stored values reach it only through `escapeXml`. */
export function adminPage(
  registry: Registry,
  view: URLSearchParams,
  now: string = new Date().toISOString(),
): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>BrewMDM vendor signing</title><style>${STYLE}</style></head><body><main><h1>Vendor signing registry</h1>
<section aria-labelledby="new-credentials-title"><h2 id="new-credentials-title">New credentials</h2><p>A new credential is shown here once, until you dismiss it. Store it before you dismiss it or leave this page.</p><div id="new-credentials"></div></section>
<template id="credential-card"><article><h3 tabindex="-1"></h3><code></code><button type="button" data-action="copy">Copy credential</button> <button type="button" data-action="dismiss">Dismiss</button><p role="status"></p></article></template>
<form id="customer"><h2>Verify customer</h2>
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
<button type="submit" data-busy="Saving...">Save verification</button><p role="alert"></p></form>
<section aria-labelledby="registry-heading"><h2 id="registry-heading" tabindex="-1">Registry</h2><p id="notice" role="status"></p>
<form id="refresh"><button type="submit" data-busy="Refreshing...">Refresh records</button> <a href="/admin/api/export" download="vendor-signing-registry.json">Export JSON</a><p role="alert"></p></form>
<div id="registry">${registryTables(registry, view, now)}</div></section>
<dialog id="issue-dialog" aria-labelledby="issue-title"><form id="issue"><h2 id="issue-title">Issue a credential for <span data-name></span></h2>
<label for="expires_in_days">Days until it expires (1 to 365)</label><input id="expires_in_days" name="expires_in_days" type="number" min="1" max="365" value="365" required>
<label for="max_uses">Maximum signings, 1 to 1000 (optional)</label><input id="max_uses" name="max_uses" type="number" min="1" max="1000">
<button type="submit" data-busy="Issuing...">Issue credential</button> <button type="button" data-action="cancel">Cancel</button><p role="alert"></p></form></dialog>
<dialog id="revoke-dialog" aria-labelledby="revoke-title" aria-describedby="revoke-effect"><form id="revoke"><h2 id="revoke-title">Revoke <span data-name></span>?</h2><p id="revoke-effect"></p>
<button type="button" data-action="cancel">Cancel</button> <button type="submit" data-busy="Revoking...">Revoke</button><p role="alert"></p></form></dialog>
</main><script>${clientScript()}</script></body></html>`;
}
