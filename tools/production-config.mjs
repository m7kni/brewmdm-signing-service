// Writes wrangler.production.toml from deployment variables in the environment.
// Run it as `just production-config`. docs/self-hosting.md lists the variables.
//
// It writes nothing unless every required variable is set and well shaped, and it prints
// variable names only, never a value: the log of a public repository is public.
import { readFileSync, writeFileSync } from "node:fs";
import process from "node:process";
import { renderProductionConfig } from "./render-production-config.ts";

const TARGET = "wrangler.production.toml";
const result = renderProductionConfig(readFileSync("wrangler.toml", "utf8"), process.env);

if (!result.ok) {
  const prefix = process.env.GITHUB_ACTIONS === "true" ? "::error::" : "";
  for (const problem of result.problems) console.error(`${prefix}${problem}`);
  console.error(
    `${TARGET} was not written, so nothing can deploy. Set the variables that docs/self-hosting.md lists, or deploy by hand from your own copy of wrangler.toml.`,
  );
  process.exit(1);
}

writeFileSync(TARGET, result.toml, { mode: 0o600 });
console.log(`Wrote ${TARGET}.`);
for (const note of result.notes) console.log(note);
