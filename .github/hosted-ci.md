# Before accepting public pull requests

Workflow labels are not an access control. A pull request can change its own workflow before any
check runs. Keep public contributions closed until you verify these settings:

- Allow the standard GitHub-hosted image used by [CI](workflows/ci.yml), the pinned actions and the
  public shared workflows: Ubuntu x64. Check the minutes budget while the repository is private.
  A waiting job is not a pass.
- Keep private runner access disabled, including repository runners.
- Require approval for all outside collaborators. Keep fork tokens read-only, with no secrets or
  write access. This repository has no environment, and its only secrets are the deployment values
  the deploy masks in its log, none of them a credential: check that this is still true, and that no deployment identity trusts a pull request ref.
- Keep `ci-success` and `pr-metadata-success` required. Require `Trusted workflow lint` from
  [Workflow policy](workflows/workflow-policy.yml) in an active ruleset for `main`, with GitHub
  Actions as the source. Keep actionlint and zizmor enforcing. A required status name alone can be
  copied, so check an outside contributor's workflow diff against the protected base before
  approving a run.
- Use [CODEOWNERS](CODEOWNERS) to request review for changes under `.github/`. Do not require
  code-owner approval while the sole maintainer is the only person with write access.

The workflow policy accepts a shared workflow by its contents. A pull request that only moves the pins
passes while each audited file is unchanged and the pinned commit is on the hub's `main`. When the
policy says a file needs a new audit, read its diff at the new commit. Check that `runs-on` still
comes only from the caller's input and that the token stays read-only. Then add the file's Git blob
id to `audited_workflows` in [the policy file](workflow-policy/policy.json), and remove an old id
once nothing pins it. A job on a hosted image other than `ubuntu-24.04` is named under `runners` in
the same file. The check reads that file from the base branch, so merge its change before the pin
bump or job that needs it. The engine beside the file is synced from `rknightion/.github`; change it
there.

Verify on a workflow-changing pull request. Check the gate and the aggregate check, confirm the
runner environment in the job logs, and check metadata and the enforced workflow on the same head.
Repeat with an approved fork and confirm that a lint error blocks merging even if the proposed
workflow omits the check. Do not grant private runner access to clear a queue.

[The deploy](workflows/deploy.yml) runs only on a push to `main` or a manual dispatch from `main`,
never for a pull request. It uses a hosted runner that joins the tailnet through a federated
identity, and an OpenBao role that must admit only this repository's deploy workflow on `main`
from a GitHub-hosted runner. Every deployment value, the place of the deploy credential included,
is a repository secret, so the tree names no deployment and the log masks each value. A fork has
neither the secrets nor the variable `SIGNING_DEPLOY_ENABLED`: its deploy job is skipped and reads
no credential. With the variable set to `true` and a secret missing, the job fails at the
configuration step and reads no credential. Do not turn a value back into a variable: the runner
prints variables. Keep it the only deploy job,
and never give it a pull request trigger. [The setup guide](../docs/self-hosting.md) lists the
secrets.
