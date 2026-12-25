import { describe, expect, it } from "vitest";
import deployWorkflow from "../.github/workflows/deploy.yml?raw";
import {
  deployVariableNames,
  renderProductionConfig,
  requiredDeployVariableNames,
} from "../tools/render-production-config";
import defaultConfiguration from "../wrangler.toml?raw";

// Synthetic values of the right shape. None names a real deployment.
const required: Record<string, string> = {
  TS_WIF_CLIENT_ID: "example-client-id",
  TS_WIF_AUDIENCE: "example-audience",
  SIGNING_DEPLOY_BAO_ADDR: "https://secrets.example.test",
  SIGNING_DEPLOY_BAO_ROLE: "example-signing-deploy",
  SIGNING_DEPLOY_BAO_PATH: "example/signing-deploy",
  SIGNING_WORKER_NAME: "example-signing",
  SIGNING_ROUTE: "signing.example.test",
  SIGNING_D1_DATABASE_NAME: "example-signing-registry",
  SIGNING_D1_DATABASE_ID: "11111111-2222-4333-8444-555555555555",
  SIGNING_R2_BUCKET: "example-signing-backups",
  ADMIN_ACCESS_ISSUER: "https://team.example.test",
  ADMIN_ACCESS_AUDIENCE: "a".repeat(64),
  MDM_VENDOR_SPKI_SHA256: "ab".repeat(32),
};
const traceExport: Record<string, string> = {
  SIGNING_OTLP_ENDPOINT: "https://otlp.example.test/otlp",
  SIGNING_SECRETS_STORE_ID: "0123456789abcdef0123456789abcdef",
  SIGNING_OTLP_SECRET_NAME: "EXAMPLE_OTLP_AUTHORIZATION",
};
const logDestination = { SIGNING_LOG_DESTINATION: "example-logs" };

/** The configuration as wrangler reads it: every line that is not a comment. */
function active(toml: string): string {
  return toml
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("#"))
    .join("\n");
}

function rendered(variables: Record<string, string | undefined>): string {
  const result = renderProductionConfig(defaultConfiguration, variables);
  if (!result.ok) throw new Error(result.problems.join("; "));
  return active(result.toml);
}

function problems(variables: Record<string, string | undefined>): string {
  const result = renderProductionConfig(defaultConfiguration, variables);
  expect(result.ok).toBe(false);
  return result.ok ? "" : result.problems.join("\n");
}

describe("deployment configuration from variables", () => {
  it("knows every variable the test supplies and no other", () => {
    expect([...requiredDeployVariableNames].sort()).toEqual(Object.keys(required).sort());
    expect([...deployVariableNames].sort()).toEqual(
      Object.keys({ ...required, ...traceExport, ...logDestination }).sort(),
    );
  });

  it("writes a complete configuration from the required variables alone", () => {
    const toml = rendered(required);
    expect(toml).toMatch(/^name = "example-signing"$/m);
    expect(toml).toContain('[[routes]]\npattern = "signing.example.test"\ncustom_domain = true');
    expect(toml).toMatch(/^database_name = "example-signing-registry"$/m);
    expect(toml).toMatch(/^database_id = "11111111-2222-4333-8444-555555555555"$/m);
    expect(toml).toMatch(/^bucket_name = "example-signing-backups"$/m);
    expect(toml).toMatch(/^ADMIN_ACCESS_ISSUER = "https:\/\/team\.example\.test"$/m);
    expect(toml).toMatch(new RegExp(`^ADMIN_ACCESS_AUDIENCE = "${"a".repeat(64)}"$`, "m"));
    expect(toml).toMatch(new RegExp(`^MDM_VENDOR_SPKI_SHA256 = "${"ab".repeat(32)}"$`, "m"));
    // Nothing of the default's placeholders is left, and nothing optional is switched on.
    expect(toml).not.toContain("00000000-0000-0000-0000-000000000000");
    expect(toml).not.toMatch(/ = ""$/m);
    expect(toml).not.toMatch(/destinations|OTLP_EXPORT_ENDPOINT|secrets_store_secrets/);
    // The access values are checked but never written to the file.
    for (const name of ["TS_WIF_CLIENT_ID", "TS_WIF_AUDIENCE", "SIGNING_DEPLOY_BAO_ADDR"])
      expect(toml).not.toContain(required[name]);
    expect(toml).not.toContain("example/signing-deploy");
  });

  it("keeps every setting of the default that is not a deployment value", () => {
    const toml = rendered(required);
    const kept = active(defaultConfiguration)
      .split("\n")
      .filter((line) => /^(main|compatibility_date|workers_dev|preview_urls|crons) = /.test(line));
    expect(kept).toHaveLength(5);
    for (const line of kept) expect(toml.split("\n")).toContain(line);
    expect(toml).toContain("[observability.traces]\nenabled = false");
    expect(toml).toMatch(/^DEPLOYMENT_ENVIRONMENT = "production"$/m);
  });

  it("switches on the log destination and the trace export only when their variables are set", () => {
    const toml = rendered({ ...required, ...traceExport, ...logDestination });
    expect(toml).toContain('[observability.logs]\nenabled = true\ndestinations = ["example-logs"]');
    expect(toml).toMatch(/^OTLP_EXPORT_ENDPOINT = "https:\/\/otlp\.example\.test\/otlp"$/m);
    expect(toml).toContain(
      [
        "[[secrets_store_secrets]]",
        'binding = "OTLP_EXPORT_AUTHORIZATION_STORE"',
        'store_id = "0123456789abcdef0123456789abcdef"',
        'secret_name = "EXAMPLE_OTLP_AUTHORIZATION"',
      ].join("\n"),
    );
    // The trace export values stay inside the [vars] table and before the next table.
    const vars = toml.slice(toml.indexOf("[vars]"), toml.indexOf("[[d1_databases]]"));
    expect(vars).toContain("OTLP_EXPORT_ENDPOINT");
  });

  it("names every missing variable and writes nothing", () => {
    const all = problems({});
    for (const name of requiredDeployVariableNames) expect(all).toContain(name);
    for (const name of requiredDeployVariableNames) {
      const one = problems({ ...required, [name]: undefined });
      expect(one).toContain(name);
      for (const other of requiredDeployVariableNames)
        if (other !== name) expect(one).not.toContain(other);
      // An empty or blank variable is a missing one: that is what an unset repository secret is.
      expect(problems({ ...required, [name]: "" })).toContain(name);
      expect(problems({ ...required, [name]: "  " })).toContain(name);
    }
  });

  it("refuses a value of the wrong shape, so no value can change the structure of the file", () => {
    const wrong: [string, string][] = [
      ["SIGNING_ROUTE", 'signing.example.test"\n[vars]\nMDM_VENDOR_SPKI_SHA256 = "x'],
      ["SIGNING_ROUTE", "https://signing.example.test"],
      ["SIGNING_ROUTE", "signing.example.test/sign"],
      ["SIGNING_WORKER_NAME", 'example"'],
      ["SIGNING_D1_DATABASE_NAME", "example registry"],
      ["SIGNING_D1_DATABASE_ID", "00000000-0000-0000-0000-000000000000"],
      ["SIGNING_D1_DATABASE_ID", "not-a-database-id"],
      ["SIGNING_R2_BUCKET", "Example_Bucket"],
      ["ADMIN_ACCESS_ISSUER", "http://team.example.test"],
      ["ADMIN_ACCESS_ISSUER", "https://team.example.test/"],
      ["ADMIN_ACCESS_ISSUER", "https://Team.example.test"],
      ["ADMIN_ACCESS_AUDIENCE", "short"],
      ["ADMIN_ACCESS_AUDIENCE", `${"a".repeat(64)}"`],
      ["MDM_VENDOR_SPKI_SHA256", "AB".repeat(32)],
      ["MDM_VENDOR_SPKI_SHA256", "ab".repeat(31)],
      ["SIGNING_DEPLOY_BAO_ADDR", "http://secrets.example.test"],
      ["SIGNING_DEPLOY_BAO_PATH", "example/../other"],
      ["SIGNING_DEPLOY_BAO_ROLE", "example role"],
      ["TS_WIF_CLIENT_ID", "example client"],
    ];
    for (const [name, value] of wrong) {
      const found = problems({ ...required, [name]: value });
      expect(found, `${name} = ${JSON.stringify(value)}`).toContain(name);
      // A refused value is never echoed back into a log.
      expect(found).not.toContain(value);
    }
    const optional: [string, string][] = [
      ["SIGNING_LOG_DESTINATION", 'logs"]'],
      ["SIGNING_OTLP_ENDPOINT", "http://otlp.example.test/otlp"],
      ["SIGNING_SECRETS_STORE_ID", "not-a-store-id"],
      ["SIGNING_OTLP_SECRET_NAME", "EXAMPLE NAME"],
    ];
    for (const [name, value] of optional)
      expect(problems({ ...required, ...traceExport, ...logDestination, [name]: value })).toContain(
        name,
      );
  });

  it("refuses a trace export that is only partly configured", () => {
    for (const name of Object.keys(traceExport)) {
      const found = problems({ ...required, ...traceExport, [name]: undefined });
      expect(found).toContain(name);
    }
    // One of the three alone is refused too, naming the two that are absent.
    const alone = problems({
      ...required,
      SIGNING_OTLP_ENDPOINT: traceExport.SIGNING_OTLP_ENDPOINT,
    });
    expect(alone).toContain("SIGNING_SECRETS_STORE_ID");
    expect(alone).toContain("SIGNING_OTLP_SECRET_NAME");
  });

  it("refuses a default configuration it no longer recognises", () => {
    const drifted = defaultConfiguration.replace('# pattern = "signing.example.com"', "");
    expect(drifted).not.toBe(defaultConfiguration);
    const result = renderProductionConfig(drifted, required);
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.problems.join("\n")).toContain("wrangler.toml");
  });
});

describe("deploy workflow", () => {
  const value = (name: string) => `\${{ secrets.${name} }}`;
  const variable = (name: string) => `${name}: ${value(name)}`;

  it("runs only for main, on a push or a manual dispatch, never for a pull request", () => {
    expect(deployWorkflow).toContain(
      "\non:\n  push:\n    branches: [main]\n  workflow_dispatch:\n\n",
    );
    expect(deployWorkflow).not.toMatch(/pull_request|workflow_run|issue_comment|schedule/);
    // The job is skipped, never failed, in a repository that has not switched it on, and a
    // half-configured one still fails closed in the configuration step. The runner logs the
    // evaluated condition, so the switch holds nothing but "true".
    expect(deployWorkflow).toContain(
      "\n    if: github.ref == 'refs/heads/main' && vars.SIGNING_DEPLOY_ENABLED == 'true'\n",
    );
    // One job, and no other trigger.
    expect(deployWorkflow.match(/^ {2}[a-z][a-z0-9_-]*:$/gm)).toEqual([
      "  push:",
      "  workflow_dispatch:",
      "  deploy:",
    ]);
  });

  it("uses a GitHub-hosted runner that joins the tailnet by federated identity", () => {
    expect(deployWorkflow.match(/^ {4}runs-on: .*$/gm)).toEqual(["    runs-on: ubuntu-24.04"]);
    expect(deployWorkflow).not.toMatch(/self-hosted|ci-fleet/);
    expect(deployWorkflow).toContain('          join-tailnet: "true"\n');
    expect(deployWorkflow).toContain(
      `          tailscale-client-id: ${value("TS_WIF_CLIENT_ID")}\n`,
    );
    expect(deployWorkflow).toContain(`          tailscale-audience: ${value("TS_WIF_AUDIENCE")}\n`);
  });

  it("takes every deployment value from a masked secret and names no deployment", () => {
    for (const name of deployVariableNames)
      expect(deployWorkflow, name).toContain(`          ${variable(name)}\n`);
    expect(deployWorkflow).toContain(`          role: ${value("SIGNING_DEPLOY_BAO_ROLE")}\n`);
    expect(deployWorkflow).toContain(`          path: ${value("SIGNING_DEPLOY_BAO_PATH")}\n`);
    expect(deployWorkflow).toContain(`          bao-addr: ${value("SIGNING_DEPLOY_BAO_ADDR")}\n`);
    // The runner prints a variable as it is and masks a secret, so the switch is the only variable.
    expect(deployWorkflow.match(/\bvars\.\w+/g)).toEqual(["vars.SIGNING_DEPLOY_ENABLED"]);
    // The credential itself is not stored in GitHub: every secret is one of the deployment values.
    const secrets = deployWorkflow.match(/\bsecrets\.\w+/g) ?? [];
    expect([...new Set(secrets)].sort()).toEqual(
      deployVariableNames.map((name) => `secrets.${name}`).sort(),
    );
    // No inherited secrets, no environment and no repository, host or path of one operator.
    expect(deployWorkflow).not.toMatch(/^\s*secrets:|^ {4}environment:|github\.repository ==/m);
    expect(deployWorkflow).not.toMatch(/m7kni|\.ts\.net|\.brewmdm\.app|vendor-signing/);
  });

  it("keeps the names, ids and shortened values that wrangler lists out of the log", () => {
    // wrangler cuts a long value short, and a mask matches only the whole value.
    const step = deployWorkflow.split("\n      - name: Deploy to Cloudflare Workers\n")[1];
    expect(step).toMatch(/^ {8}env:\n {10}WRANGLER_LOG: warn$/m);
  });

  it("writes the configuration before it reads the credential, and deploys only from that file", () => {
    const migrate = [
      "npx --no-install wrangler",
      "d1 migrations apply REGISTRY --remote",
      "--config wrangler.production.toml",
    ].join(" ");
    const order = [
      "just production-config",
      "npm ci --ignore-scripts",
      "/actions/bao-secret@",
      migrate,
      "npx --no-install wrangler deploy --config wrangler.production.toml",
    ].map((step) => deployWorkflow.indexOf(step));
    expect(order.every((at) => at > 0)).toBe(true);
    expect([...order].sort((a, b) => a - b)).toEqual(order);
    expect(deployWorkflow.match(/--config wrangler\.production\.toml/g)).toHaveLength(2);
    expect(deployWorkflow).not.toContain("wrangler-action");
    const postCredential = deployWorkflow.split("/actions/bao-secret@")[1] ?? "";
    expect(postCredential).not.toMatch(/\bnpm\s+(?:i|install|ci)\b/);
    expect(postCredential).not.toMatch(/\bnpx\s+(?!--no-install\b)/);
  });
});
