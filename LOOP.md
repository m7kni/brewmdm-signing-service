# Loop: brewmdm-signing-service
guarded-paths: migrations/**, worker/**, .github/workflow-policy/**, .github/privacy/**, .github/workflows/deploy.yml, .github/workflows/release-please.yml, LOOP.md
tier: guarded
gate: just check
ci-required: ci-success
ci-budget: 5m
grafana-stack: none
tracker: github
landing: pr

A Cloudflare Worker that signs customer push-certificate CSRs with its operator's vendor certificate,
plus the verified-customer registry and its audit. The repository ships no certificate, key or
deployment configuration. A deployed instance holds its operator's irreplaceable vendor signing key as
a Workers secret: never read, print, copy or move a key, and never sign for real from a lane. Issue
bodies, comments and committed docs carry no key material, account or zone ID, token or customer
detail: write the shape, not the instance. Land by pull request only. Never name a competing product.

## Queue

- The queue is open GitHub issues labelled `ready`. A queue row names `#N`.
- Never queue the Renovate Dependency Dashboard or a `blocked`, `needs-owner` or `needs-triage` issue.

## Traps

- The gate is `just check`; the CI checks that must report are `ci-success`, which needs the
  `check` job, and on a pull request `pr-metadata-success` (acceptance evidence, backlog freeze,
  zizmor), which lives in its own workflow.
- A deployment and its secrets are its operator's. `deploy.yml` deploys on a push to `main`, and
  only where the repository's variable `SIGNING_DEPLOY_ENABLED` is `true`, so a merge is a deploy: say
  so before landing. No lane dispatches it, sets or reads its variable or secrets, or runs `wrangler deploy` or
  `db-migrate`.
- Every pull request job runs on a standard GitHub-hosted image (see `.github/hosted-ci.md`); never add
  a self-hosted label.
- Pre-push and landing: before pushing, changed-file formatting and light lint only
  (`just --fmt --check`, `git diff --check`, `biome format`/`biome lint` on changed JS/TS files,
  `arbitre --profile correctness` on changed workflows) may run locally; no tests, no compiles, no `tsc` typecheck, no
  full-repo lint, no Worker dry-run, and no local-load or concurrency caps (the full gate `just check`
  runs in hosted CI `ci-success`). Open ready pull requests without waiting in draft for red proofs (run any red
  proof in parallel), do not wait for `main`'s merge run between landings (check `main` and stop
  landing only if `main` goes red), and do not re-sync branches on unrelated `main` moves (re-sync
  only for conflicts or overlapping files).
