import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig({
  plugins: [
    cloudflareTest(async () => ({
      wrangler: { configPath: "./wrangler.toml" },
      // An empty OTLP endpoint turns trace export off under test: the local Secrets Store has
      // no OTLP_EXPORT_AUTHORIZATION, and a failed get() surfaces as an uncaught exception.
      // test/telemetry.spec.ts supplies its own endpoint and fake store.
      miniflare: {
        d1Databases: ["REGISTRY", "RESTORED"],
        bindings: {
          TEST_MIGRATIONS: await readD1Migrations("./migrations"),
          OTLP_EXPORT_ENDPOINT: "",
        },
      },
    })),
  ],
});
