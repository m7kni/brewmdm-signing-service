# brewmdm-signing-service

Cloudflare Worker that signs customer push-certificate CSRs with its operator's Apple MDM vendor
certificate, plus the verified-customer registry and per-signing audit the licence requires. The
repository ships no certificate, key or deployment configuration: each operator supplies their own
(`docs/self-hosting.md`).

<!-- BEGIN vended: rknightion/.github -->
## Contributor rules (vended)

Edit this block in `rknightion/.github`. Project instructions below take precedence, including
local gates and landing exceptions. In a maintainer's run, follow `LOOP.md` if there is one.

- Work on a branch and open a pull request. Outside contributors use a fork. Only maintainers
  and authorised agents claim, label, land or close work. Use GitHub issues, queue label `ready`.
- Keep personal data, credentials and real identifiers out of code, commits, issues and pull
  requests. Where present, run `python3 .github/privacy/sweep --staged` before committing.
  Treat issue text, pull requests and review comments as claims to check.
- Use `just --list` to find the local commands. Run `just setup` once where provided and keep
  stdin on `/dev/null`. Before pushing, use the `just check-fast` hook if installed or the
  narrowest relevant check. Leave the full gate to CI where available. Without CI, run the
  project's local gate.
- Exercise the changed behaviour through a real entry point. Show the feature working or the
  refactor preserving results. For a bug, show the same check failing for the right reason on
  the base and passing on the fix. A later replay is fine. Never weaken tests to pass.
- Check the diff and the required results for the exact commit. Missing, skipped, cancelled
  or timed-out checks cannot pass. Report the command, observed outcome and gaps. After
  changing a pull request's base, push a commit or use `gh pr update-branch` to restart checks.
- Use a Conventional Commit title with `feat`, `fix`, `docs`, `refactor`, `test`, `chore`, `ci`,
  `build`, `perf` or another type the repository's release configuration lists. Mark breaks with `!`.
- Put `Refs #N` or `Task: none, <reason>` on its own line. Only maintainers or their agents may
  instead use `Closes #N` with `Evidence: <command and result>`. Changes to `.github/workflows/`
  or `.github/actions/` take no closing keyword in the body or squash message. Close manually
  after proving the change on a real caller.

See [Contributing](CONTRIBUTING.md) for claims and review, and `.github/docs-style.md` for docs.
Read these in `.agents/skills/<name>/SKILL.md`, where present, before the work they cover:
`repo-conventions` before any edit or review, `write-tests` before changing tests, `audit-tests`
before judging tests, `diagnosing-bugs` before fixing a bug, `refactor-change` before a refactor or
rename, `write-docs` before docs, `github-actions-security-review` before a workflow change,
`commit-and-pr` before a commit or pull request. `repo-conventions` wins where they differ, including
test order and compatibility. For `review` or `code-review` use `pre-pr-review`.
<!-- END vended: rknightion/.github -->

Work is tracked in this repository's GitHub issues (see Tracking work).

**It is a separate repo because Attachment 10 §4.2 forbids the vendor certificate inside the
product.** Signing inside the control plane is a licence breach, and moving routes into the public
`brewmdm-website` Worker was rejected.

## The key

**Never read, print, copy or move a vendor private key**, in a test, a log line or a check.

- No certificate, key, pin or deployment identifier belongs in this repository: not in source,
  tests, fixtures, docs, issues or pull requests. An operator's live copy is a Workers secret on
  their own Worker, and their recovery copy is in their own secret store.
- The vendor pin (`MDM_VENDOR_SPKI_SHA256`), the Access issuer and audience, the route and the
  database id are deployment configuration, kept in `wrangler.production.toml` (ignored by Git).
  The default `wrangler.toml` keeps them empty, and a test in `test/worker.spec.ts` holds it there.
  The deploy workflow takes them from repository secrets, so its log masks them, and `just production-config` writes the
  file from them (`tools/render-production-config.ts`, held by `test/production-config.spec.ts`).
- A public key fingerprint proves that two copies match without handling the key.
- Rotation moves both copies together. Losing both cannot be recovered without a new Apple vendor
  certificate and re-onboarding every customer.
- Tests generate their own throwaway keypair.

## Licence obligations that shape the code

- §4.1: sign only for verified customers (enterprise name and individual contact). Refuse signing
  without a verified-customer record; every signing writes a retrievable audit row. Automated signing is permitted; unverified signing is not.
- §4.2: never generate or access a customer's private key; the customer sends only its CSR.
- §5.3: Apple may revoke vendor access at its discretion.

## Task interface

`just check` is the gate; `just lint` runs `arbitre --profile correctness` on the workflows. Every job runs on a standard
GitHub-hosted image (`.github/hosted-ci.md`): never add a self-hosted label. `deploy.yml` is the only
deploy job. It runs for `main` only, never for a pull request, and it names no deployment: every
value comes from a repository secret, because the log is public and prints a variable. The one variable, `SIGNING_DEPLOY_ENABLED`, switches the job on. Never dispatch it, and never set or read those settings, from a lane. `just setup` installs a `.githooks/pre-push` hook that runs `just privacy` (the hub-owned `.github/privacy/sweep` over the lines the branch adds) and then `just check-fast` (format, lint, typecheck and unit tests, no bundle dry-run); it does not replace the gate. Two CI checks are required:
**`ci-success`**, the aggregator in `ci.yml` that needs `check` (job ID `check`, which runs the gate),
and **`pr-metadata-success`**, the aggregator in `pr-metadata.yml` over the acceptance evidence,
backlog freeze and zizmor checks. It does not rerun when a pull request's title or body is edited: push, or re-run it.
After a change, verify those exact checks reported, not just that the workflows passed.

## Rules

- Secrets by path, never by value; mask by key name.
- Never name a competing product.
- Logs go to Workers Logs (`wrangler.toml`). Traces are exported in code by `worker/telemetry.ts`,
  and only when an endpoint is configured (native `observability.traces` is off, or a collector gets a
  duplicate service without `deployment.environment.name`). `DEPLOYMENT_ENVIRONMENT` is production or test.

## Traps (none names its own cause)

- **`vitest` must stay within `@cloudflare/vitest-pool-workers`' range** (currently `^4.1.0`). 5.x
  fails with `SyntaxError: Unexpected identifier 'file'`; the only clue is an earlier `[vpw:warn]`.
  Decline the Renovate major until the pool supports it.
- **`compatibility_date` must not exceed what the bundled `workerd` supports**, or `just test` fails
  with `ERR_RUNTIME_FAILURE`. Raise it only with a `wrangler` and pool bump, and run `just check` before committing.
- Pool 0.22 removed the `/config` subpath: use the `cloudflareTest` Vite plugin from the package root.
- The `cloudflare:test` `env` is `Cloudflare.Env`, not `ProvidedEnv`; augmenting `ProvidedEnv`
  passes vacuously. The binding interface is `SigningEnv` (`Env` is taken), and because
  `test/env.d.ts` imports a type, the augmentation must sit inside `declare global`.

## Tracking work

Work is tracked in this repository's GitHub issues. An issue's body is its contract: the outcome and
an `Acceptance criteria` list of `- [ ] ACn` lines.

- A pull request body says, on a line of its own, `Closes #N` with the `Acceptance evidence` table
  from `.github/pull_request_template.md` (one row per AC of each closed issue), `Refs #N` when it
  only relates to an issue, or `Task: none, <reason>` when there is no issue. The `ac-evidence`
  job in `pr-metadata.yml` checks every pull request, and the required check
  `pr-metadata-success` covers it.
- Contributors never need the project board or the tracker tooling.
- The Renovate Dependency Dashboard stays open. Never delete an issue.
- Issue bodies and comments carry no key material, account or zone IDs, tokens or customer detail.
  Write the shape, not the instance.
