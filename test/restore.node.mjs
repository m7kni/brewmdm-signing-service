import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { isDeepStrictEqual } from "node:util";

// Keep Wrangler's local state and all synthetic exports outside the checkout.
test("restore both a snapshot and a full Wrangler export into new databases", (t) => {
  const cwd = mkdtempSync(join(tmpdir(), "registry-"));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const run = (args, success = true) => {
    const result = spawnSync(process.execPath, args, {
      cwd,
      encoding: "utf8",
      timeout: 30000,
      env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
    });
    assert.equal(
      result.status,
      success ? 0 : 1,
      `unexpected exit for ${args.slice(1, 3).join(" ")}`,
    );
    return result;
  };
  const d1 = (command, name, ...args) =>
    run([resolve("node_modules/wrangler/bin/wrangler.js"), "d1", command, name, "--local", ...args])
      .stdout;
  writeFileSync(
    join(cwd, "wrangler.json"),
    JSON.stringify({
      name: "restore-test",
      compatibility_date: "2026-01-01",
      d1_databases: ["source", "snapshot", "archive"].map((name) => ({
        binding: name,
        database_name: name,
        database_id: randomUUID(),
      })),
    }),
  );
  const schema = ["0001_registry.sql", "0002_credential_limits_and_eligibility.sql"]
    .map((file) => readFileSync(resolve("migrations", file), "utf8"))
    .join("\n");
  writeFileSync(
    join(cwd, "seed.sql"),
    `${schema}
    INSERT INTO verified_customers (id, enterprise_name, contact_name, contact_email, verified_by, verified_at)
      VALUES ('a', 'Synthetic', 'Test', 'test@example.test', 'Test', 'then');
    INSERT INTO signing_credentials (id, customer_id, credential_digest, revoked_at)
      VALUES ('b', 'a', '${createHash("sha256").update(randomUUID()).digest("hex")}', 'later');
    INSERT INTO signing_audits VALUES ('c','a','b','Synthetic','Test','test@example.test','Test','then','csr','artifact','chain','version','now','enterprise');`,
  );
  d1("execute", "source", "--file", "seed.sql");
  const rows = (name) =>
    JSON.parse(
      d1(
        "execute",
        name,
        "--json",
        "--command",
        "SELECT * FROM verified_customers; SELECT * FROM signing_credentials; SELECT * FROM signing_audits;",
      ),
    ).map((query) => query.results);
  const expected = rows("source");
  assert.deepEqual(
    expected.map((table) => table.length),
    [1, 1, 1],
  );
  d1("export", "source", "--output", "archive.sql");
  d1("execute", "archive", "--file", "archive.sql");
  assert.ok(isDeepStrictEqual(rows("archive"), expected), "SQL export changed rows");

  for (const action of [
    "UPDATE signing_audits SET signed_at = 'changed'",
    "DELETE FROM signing_audits",
  ]) {
    const result = run(
      [
        resolve("node_modules/wrangler/bin/wrangler.js"),
        "d1",
        "execute",
        "archive",
        "--local",
        "--command",
        action,
      ],
      false,
    );
    assert.ok(
      result.stderr.includes("signing audits are immutable"),
      "archive lost audit protection",
    );
  }

  const [customers, credentials, audits] = expected;
  const input = {
    schema_version: 2,
    counts: { customers: 1, credentials: 1, audits: 1 },
    customers,
    credentials,
    audits,
  };
  const convert = (data, success, checksum) => {
    const payload = JSON.stringify(data);
    writeFileSync(join(cwd, "backup.json"), payload);
    const hash = checksum ?? createHash("sha256").update(payload).digest("hex");
    const result = run([resolve("tools/restore.mjs"), "backup.json", hash, "restore.sql"], success);
    assert.equal(result.stdout.length, 0);
    assert.ok(!result.stderr.includes(customers[0].contact_email));
    assert.ok(!result.stderr.includes(credentials[0].credential_digest));
  };
  convert(input, false, "0".repeat(64));
  convert({ ...input, schema_version: 1 }, false);
  convert({ ...input, credentials: [] }, false);
  assert.ok(!existsSync(join(cwd, "restore.sql")));
  convert(input, true);
  const file = join(cwd, "restore.sql");
  assert.equal(statSync(file).mode & 0o777, 0o600);
  convert(input, false);
  writeFileSync(join(cwd, "snapshot.sql"), `${schema}\n${readFileSync(file, "utf8")}`);
  d1("execute", "snapshot", "--file", "snapshot.sql");
  assert.ok(isDeepStrictEqual(rows("snapshot"), expected), "snapshot changed rows");
});
