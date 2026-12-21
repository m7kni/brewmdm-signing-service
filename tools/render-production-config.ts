/**
 * Builds a deployment's wrangler configuration from the default one and a set of named
 * variables. Pure: it reads no file, environment or network, so the tests run it as it is.
 * tools/production-config.mjs is the command around it, and .github/workflows/deploy.yml and
 * docs/self-hosting.md say where the variables come from.
 *
 * Every value is checked against a narrow shape before it is used. None of the shapes admits a
 * quote, a backslash or a line break, so no value can change the structure of the file. A value
 * that fails is named, never echoed.
 */

type DeployVariables = Readonly<Record<string, string | undefined>>;

type RenderResult = { ok: true; toml: string; notes: string[] } | { ok: false; problems: string[] };

type Rule = Readonly<{ name: string; shape: RegExp; expects: string }>;

const PLACEHOLDER_DATABASE_ID = "00000000-0000-0000-0000-000000000000";
const NAME = /^[A-Za-z0-9_-]{1,64}$/;
const IDENTIFIER = /^[\w.:/@-]{1,256}$/;

/** Checked before a deploy and used by the workflow, but never written to the file. */
const ACCESS: readonly Rule[] = [
  { name: "TS_WIF_CLIENT_ID", shape: IDENTIFIER, expects: "a federated identity client id" },
  { name: "TS_WIF_AUDIENCE", shape: IDENTIFIER, expects: "a federated identity audience" },
  {
    name: "SIGNING_DEPLOY_BAO_ADDR",
    shape: /^https:\/\/[A-Za-z0-9.-]+$/,
    expects: "an https origin with no path",
  },
  { name: "SIGNING_DEPLOY_BAO_ROLE", shape: /^[A-Za-z0-9_-]{1,128}$/, expects: "a role name" },
  {
    name: "SIGNING_DEPLOY_BAO_PATH",
    shape: /^[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/,
    expects: "a secret path of plain segments",
  },
];

const REQUIRED: readonly Rule[] = [
  {
    name: "SIGNING_WORKER_NAME",
    shape: /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/,
    expects: "a Worker name",
  },
  {
    name: "SIGNING_ROUTE",
    shape: /^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/,
    expects: "a lowercase hostname with no scheme or path",
  },
  { name: "SIGNING_D1_DATABASE_NAME", shape: NAME, expects: "a database name" },
  {
    name: "SIGNING_D1_DATABASE_ID",
    shape: /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
    expects: "a database id",
  },
  {
    name: "SIGNING_R2_BUCKET",
    shape: /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/,
    expects: "a bucket name",
  },
  {
    name: "ADMIN_ACCESS_ISSUER",
    shape: /^https:\/\/[a-z0-9.-]+$/,
    expects: "a lowercase https origin with no trailing slash",
  },
  { name: "ADMIN_ACCESS_AUDIENCE", shape: /^[\w.-]{8,256}$/, expects: "an audience tag" },
  {
    name: "MDM_VENDOR_SPKI_SHA256",
    shape: /^[0-9a-f]{64}$/,
    expects: "64 lowercase hex characters",
  },
];

const LOG_DESTINATION: Rule = {
  name: "SIGNING_LOG_DESTINATION",
  shape: NAME,
  expects: "a log destination name",
};

/** Trace export needs all three or none. */
const TRACE_EXPORT: readonly Rule[] = [
  {
    name: "SIGNING_OTLP_ENDPOINT",
    shape: /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:\/[A-Za-z0-9._~-]+)*$/,
    expects: "an https OTLP base URL",
  },
  { name: "SIGNING_SECRETS_STORE_ID", shape: /^[0-9a-f]{32}$/, expects: "a secrets store id" },
  { name: "SIGNING_OTLP_SECRET_NAME", shape: NAME, expects: "a secret name" },
];

export const requiredDeployVariableNames: readonly string[] = [...ACCESS, ...REQUIRED].map(
  (rule) => rule.name,
);

export const deployVariableNames: readonly string[] = [
  ...requiredDeployVariableNames,
  LOG_DESTINATION.name,
  ...TRACE_EXPORT.map((rule) => rule.name),
];

/** The lines of the default configuration that a deployment replaces, each present exactly once. */
const ANCHOR = {
  name: 'name = "brewmdm-signing-service"',
  route: ["# [[routes]]", '# pattern = "signing.example.com"', "# custom_domain = true"].join("\n"),
  logs: ["[observability.logs]", "enabled = true"].join("\n"),
  issuer: 'ADMIN_ACCESS_ISSUER = ""',
  audience: 'ADMIN_ACCESS_AUDIENCE = ""',
  pin: 'MDM_VENDOR_SPKI_SHA256 = ""',
  otlp: '# OTLP_EXPORT_ENDPOINT = "https://otlp.example.com/otlp"',
  store: [
    "# [[secrets_store_secrets]]",
    '# binding = "OTLP_EXPORT_AUTHORIZATION_STORE"',
    '# store_id = "<your secrets store id>"',
    '# secret_name = "OTLP_EXPORT_AUTHORIZATION"',
  ].join("\n"),
  databaseName: 'database_name = "brewmdm-signing-service"',
  databaseId: `database_id = "${PLACEHOLDER_DATABASE_ID}"`,
  bucket: 'bucket_name = "brewmdm-signing-service-backups"',
} as const;

const HEADER = [
  "# Written by `just production-config` from deployment variables.",
  "# Do not edit or commit this file: change the variables and write it again.",
].join("\n");

function isSet(value: string | undefined): value is string {
  return typeof value === "string" && value.trim() !== "";
}

export function renderProductionConfig(base: string, variables: DeployVariables): RenderResult {
  const problems: string[] = [];
  const values = new Map<string, string>();

  const check = (rule: Rule): void => {
    const value = variables[rule.name];
    if (!isSet(value)) problems.push(`Deployment variable ${rule.name} is not set.`);
    else if (!rule.shape.test(value))
      problems.push(`Deployment variable ${rule.name} is not ${rule.expects}.`);
    else values.set(rule.name, value);
  };

  for (const rule of [...ACCESS, ...REQUIRED]) check(rule);
  if (values.get("SIGNING_D1_DATABASE_ID") === PLACEHOLDER_DATABASE_ID) {
    values.delete("SIGNING_D1_DATABASE_ID");
    problems.push(
      "Deployment variable SIGNING_D1_DATABASE_ID is the placeholder, not a database id.",
    );
  }

  const logDestination = isSet(variables[LOG_DESTINATION.name]);
  if (logDestination) check(LOG_DESTINATION);

  const traceExport = TRACE_EXPORT.some((rule) => isSet(variables[rule.name]));
  if (traceExport) {
    const names = TRACE_EXPORT.map((rule) => rule.name).join(", ");
    for (const rule of TRACE_EXPORT) {
      if (isSet(variables[rule.name])) check(rule);
      else
        problems.push(
          `Deployment variable ${rule.name} is not set. Trace export needs all of ${names}, or none.`,
        );
    }
  }

  // Each anchor is matched as whole lines, exactly once, so a default configuration that has
  // moved on is refused rather than half rewritten.
  let toml = `\n${base.replaceAll("\r\n", "\n")}`;
  if (!toml.endsWith("\n")) toml += "\n";
  const replace = (anchor: string, next: string): void => {
    const parts = toml.split(`\n${anchor}\n`);
    if (parts.length !== 2) {
      const first = anchor.split("\n")[0] ?? anchor;
      problems.push(
        `wrangler.toml no longer holds exactly one \`${first}\` line, so no deployment configuration can be written from it.`,
      );
      return;
    }
    toml = parts.join(`\n${next}\n`);
  };
  const value = (name: string): string => values.get(name) ?? "";

  replace(ANCHOR.name, `name = "${value("SIGNING_WORKER_NAME")}"`);
  replace(
    ANCHOR.route,
    ["[[routes]]", `pattern = "${value("SIGNING_ROUTE")}"`, "custom_domain = true"].join("\n"),
  );
  replace(
    ANCHOR.logs,
    logDestination
      ? [ANCHOR.logs, `destinations = ["${value(LOG_DESTINATION.name)}"]`].join("\n")
      : ANCHOR.logs,
  );
  replace(ANCHOR.issuer, `ADMIN_ACCESS_ISSUER = "${value("ADMIN_ACCESS_ISSUER")}"`);
  replace(ANCHOR.audience, `ADMIN_ACCESS_AUDIENCE = "${value("ADMIN_ACCESS_AUDIENCE")}"`);
  replace(ANCHOR.pin, `MDM_VENDOR_SPKI_SHA256 = "${value("MDM_VENDOR_SPKI_SHA256")}"`);
  replace(
    ANCHOR.otlp,
    traceExport ? `OTLP_EXPORT_ENDPOINT = "${value("SIGNING_OTLP_ENDPOINT")}"` : ANCHOR.otlp,
  );
  replace(
    ANCHOR.store,
    traceExport
      ? [
          "[[secrets_store_secrets]]",
          'binding = "OTLP_EXPORT_AUTHORIZATION_STORE"',
          `store_id = "${value("SIGNING_SECRETS_STORE_ID")}"`,
          `secret_name = "${value("SIGNING_OTLP_SECRET_NAME")}"`,
        ].join("\n")
      : ANCHOR.store,
  );
  replace(ANCHOR.databaseName, `database_name = "${value("SIGNING_D1_DATABASE_NAME")}"`);
  replace(ANCHOR.databaseId, `database_id = "${value("SIGNING_D1_DATABASE_ID")}"`);
  replace(ANCHOR.bucket, `bucket_name = "${value("SIGNING_R2_BUCKET")}"`);

  if (problems.length > 0) return { ok: false, problems };
  return {
    ok: true,
    toml: `${HEADER}\n${toml.slice(1)}`,
    notes: [
      `Log destination: ${logDestination ? "set" : "not set, logs stay in Workers Logs"}.`,
      `Trace export: ${traceExport ? "on" : "off"}.`,
    ],
  };
}
