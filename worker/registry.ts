/** Records in one page of an admin listing and of each table on the admin page. */
const PAGE_SIZE = 100;
/** Rows one query of a full export or backup reads. */
const BATCH_SIZE = 500;

const CREDENTIAL_COLUMNS = "id, customer_id, created_at, expires_at, max_uses, revoked_at";
const TABLES = {
  customers: { from: "verified_customers", columns: "*" },
  // The digest stays out of everything an admin can read. Only the backup holds it.
  credentials: { from: "signing_credentials", columns: CREDENTIAL_COLUMNS },
  audits: { from: "signing_audits", columns: "*" },
} as const;

export type RegistryTable = keyof typeof TABLES;
export type Cursors = Record<RegistryTable, number>;
export type Page<T> = {
  items: T[];
  /** Pass this back as `cursor` for the next, older page. Null on the last page. */
  next_cursor: string | null;
};
type Row = Record<string, unknown>;

/**
 * The `cursor` value of a request, or null when it is not one. No cursor means the newest page.
 * Pages follow SQLite's rowid, which is insertion order and needs no further index.
 */
export function parseCursor(value: string | null): number | null {
  if (value === null) return Number.MAX_SAFE_INTEGER;
  return /^[1-9]\d{0,14}$/.test(value) ? Number(value) : null;
}

/**
 * The admin page keeps every cursor it passed, comma-separated, so that it can step back one page.
 * The last one is the page on show.
 */
export function parseTrail(value: string | null): number | null {
  if (value === null) return parseCursor(null);
  const cursors = value.split(",").map(parseCursor);
  return cursors.includes(null) ? null : (cursors.at(-1) ?? null);
}

/** A further restriction on a page. Its `?` placeholders take `values`, in order. */
export type Condition = { sql: string; values: string[] };

/** A query for one page, newest first. It reads one row more, to learn whether a next page exists. */
export function pageStatement(
  database: D1Database,
  query: {
    columns: string;
    from: string;
    rowid: string;
    where?: Condition[];
    after?: Condition[];
  },
  cursor: number,
): D1PreparedStatement {
  const where = query.where ?? [];
  const after = query.after ?? [];
  const restrictions = where.map(({ sql }) => ` AND (${sql})`).join("");
  const innerSql = `SELECT ${query.rowid} AS page_cursor, ${query.columns} FROM ${query.from} WHERE ${query.rowid} < ?${restrictions} ORDER BY ${query.rowid} DESC`;
  const innerValues = [cursor, ...where.flatMap(({ values }) => values)];
  if (after.length === 0) {
    return database.prepare(`${innerSql} LIMIT ?`).bind(...innerValues, PAGE_SIZE + 1);
  }
  // LIMIT -1 keeps SQLite from flattening the CTE so projected subqueries run once per candidate.
  const postRestrictions = after.map(({ sql }) => `(${sql})`).join(" AND ");
  return database
    .prepare(
      `WITH candidates AS (${innerSql} LIMIT -1) SELECT * FROM candidates WHERE ${postRestrictions} ORDER BY page_cursor DESC LIMIT ?`,
    )
    .bind(...innerValues, ...after.flatMap(({ values }) => values), PAGE_SIZE + 1);
}

/** Turn the rows of a `pageStatement` into a page. */
export function toPage<T>(result: D1Result | undefined): Page<T> {
  const rows = (result?.results ?? []) as Row[];
  const shown = rows.slice(0, PAGE_SIZE);
  return {
    items: shown.map(withoutCursor) as T[],
    next_cursor: rows.length > PAGE_SIZE ? String(shown.at(-1)?.page_cursor) : null,
  };
}

function withoutCursor({ page_cursor: _, ...row }: Row): Row {
  return row;
}

export async function listRecords(
  database: D1Database,
  table: RegistryTable,
  cursor: number,
): Promise<Page<Row>> {
  return toPage(await pageStatement(database, { ...TABLES[table], rowid: "rowid" }, cursor).all());
}

/**
 * Every record that exists when the read starts, oldest first, in batches of bounded size. The end
 * of each table is fixed in one transaction, so a record never refers to a missing one.
 */
export async function readAllRecords(
  database: D1Database,
  { digests }: { digests: boolean },
): Promise<Record<RegistryTable, Row[]>> {
  const names = ["customers", "credentials", "audits"] as const;
  const ends = await database.batch<{ last: number }>(
    names.map((name) =>
      database.prepare(`SELECT COALESCE(MAX(rowid), 0) AS last FROM ${TABLES[name].from}`),
    ),
  );
  const records: Record<RegistryTable, Row[]> = { customers: [], credentials: [], audits: [] };
  for (const [index, name] of names.entries()) {
    const columns = digests ? "*" : TABLES[name].columns;
    const last = ends[index]?.results[0]?.last ?? 0;
    let after = 0;
    while (after < last) {
      const { results } = await database
        .prepare(
          `SELECT rowid AS page_cursor, ${columns} FROM ${TABLES[name].from} WHERE rowid > ? AND rowid <= ? ORDER BY rowid LIMIT ?`,
        )
        .bind(after, last, BATCH_SIZE)
        .all();
      records[name].push(...results.map(withoutCursor));
      if (results.length < BATCH_SIZE) break;
      after = Number(results.at(-1)?.page_cursor);
    }
  }
  return records;
}
