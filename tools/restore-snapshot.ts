// Schema 2 in backupRegistry. Never take SQL identifiers from a backup.
const tables = [
  {
    key: "customers",
    table: "verified_customers",
    columns:
      "id enterprise_name contact_name contact_email verified_by verified_at revoked_at created_at eligibility_category verification_notes",
  },
  {
    key: "credentials",
    table: "signing_credentials",
    columns: "id customer_id credential_digest created_at revoked_at expires_at max_uses",
  },
  {
    key: "audits",
    table: "signing_audits",
    columns:
      "id customer_id credential_id enterprise_name contact_name contact_email verified_by verified_at csr_sha256 artifact_sha256 chain_fingerprint chain_version signed_at eligibility_category",
  },
] as const;

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

const encoder = new TextEncoder();

function literal(column: string, value: unknown): string {
  if (value === null && ["revoked_at", "expires_at", "max_uses"].includes(column)) return "NULL";
  if (column === "max_uses") {
    if (typeof value === "number" && Number.isSafeInteger(value) && value > 0) return String(value);
    throw new Error("Invalid credential limit");
  }
  if (typeof value !== "string") throw new Error("Missing or invalid text field");
  if (column === "credential_digest" && !/^[0-9a-f]{64}$/.test(value)) {
    throw new Error("Invalid credential digest");
  }
  // A single line per statement, even for multiline notes. No SQL quoting or splitting ambiguity.
  return `CAST(X'${hex(encoder.encode(value))}' AS TEXT)`;
}

/** Verify the original R2 bytes before preparing inserts for an empty, migrated registry. */
export async function restoreSql(bytes: ArrayBuffer, sha256: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  if (hex(new Uint8Array(digest)) !== sha256) throw new Error("Checksum mismatch");
  const snapshot = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  if (snapshot.schema_version !== 2) throw new Error("Unsupported snapshot version");

  // Fail a NOT NULL constraint before writing any rows if the destination is not empty.
  const occupied = tables.map(({ table }) => `EXISTS(SELECT 1 FROM ${table})`).join(" OR ");
  const sql = [`INSERT INTO verified_customers (id) SELECT NULL WHERE ${occupied};`];
  for (const { key, table, columns } of tables) {
    const rows = snapshot[key];
    if (!Array.isArray(rows) || rows.length !== snapshot.counts?.[key]) {
      throw new Error("Snapshot count mismatch");
    }
    const names = columns.split(" ");
    for (const row of rows) {
      if (Object.keys(row).length !== names.length) throw new Error("Unexpected columns");
      const values = names.map((name) => literal(name, row[name]));
      sql.push(`INSERT INTO ${table} (${names.join(",")}) VALUES (${values.join(",")});`);
    }
  }
  return sql.join("\n");
}
