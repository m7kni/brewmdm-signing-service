// Types for the `cloudflare:test` module's `env`.
//
// Three things here are easy to get wrong and every one of them fails quietly.
// The pool types `env` as `Cloudflare.Env`, not the older `ProvidedEnv`, so
// augmenting `ProvidedEnv` compiles and does nothing. `Env` is a global name
// from the Workers types, so calling the worker's binding interface `Env`
// resolves to that one instead, hence `SigningEnv`. And the `import type` below
// makes this file a module, so the augmentation has to go inside
// `declare global` or it is scoped to this file and reaches nothing.
//
// Without all three the vendor-key assertion in the suite passes vacuously.
import type { SigningEnv } from "../worker/index.ts";

declare global {
  namespace Cloudflare {
    interface Env extends SigningEnv {
      RESTORED: D1Database;
      TEST_MIGRATIONS: { name: string; queries: string[] }[];
    }
  }
}
