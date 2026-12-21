# Vendor signing dependency advisory triage

## Immutable inventory

Observed on 2026-10-02 at 00:39 UTC against source
`ba55a1cf48b0c460940497961555a37c2a1aaacb`. The original `package-lock.json`
SHA-256 is `2c0ac3167eae60468c5dc8e25efcbabc9695f9a478200963204e894847aa2a44`.
The remediated lockfile SHA-256 is
`0338e678d327cc418b13ef1d82d7da30fa4f8ceedacb3654246c7de21003c547`.

The original full `npm audit --json` reports **five high-severity vulnerable
package entries**, not five independent advisory IDs. `sharp` contributes one
advisory and `undici` ten; the other three entries are propagated findings on
`miniflare`, `wrangler`, and `@cloudflare/vitest-pool-workers`.
The original `npm audit --omit=dev --json` reports zero vulnerabilities.

The current GitHub Dependabot API inventory contains **eleven open alerts**:
one high on sharp, two high, five medium, and three low on undici. GitHub uses
`medium` where npm uses `moderate`. All eleven are development-scope transitive
lockfile findings. These match the eleven distinct npm GHSA IDs below exactly.
The earlier push summary of two alerts (one high and one moderate) is a historical
notification, not the current inventory. Those severities match alerts 1 and 2;
alerts 3 through 11 have creation timestamps on 2026-10-01. The captured inventory
reconciles present identities and counts but cannot establish the precise timing
or completeness of that earlier push notification.

## Locked dependency paths and reachability

All affected packages have `dev: true` in the original lockfile:

- Test tooling: `@cloudflare/vitest-pool-workers@0.22.0` directly uses
  `miniflare@5.20260815.0-alpha` and nested `wrangler@4.124.0`, which uses the
  same Miniflare version. This Miniflare pins `sharp@0.35.2` and `undici@7.29.0`.
- Build/deploy tooling: top-level `wrangler@4.135.0` uses nested
  `miniflare@5.20260918.0-alpha`, which pins `sharp@0.35.4` (already fixed) and
  shares `undici@7.29.0` (affected).

The deployed entry point is `worker/index.ts`. Its external runtime imports are
`reflect-metadata` and `@peculiar/x509`, not Miniflare, sharp, or undici. Neither
advised dependency is part of the production dependency graph. Workers' native
HTTP runtime is not the lockfile's Node undici implementation. The local dry-run
bundle and existing Worker tests exercise the actual build and signing boundary;
this is not a claim about unrelated advisories in a hosted runtime or Node itself.

Development reachability is separate from production exposure. Miniflare loads
undici for its local HTTP machinery. Its sharp imports occur in
`imagesLocalFetcher` and `cfImageLocalFetcher`. The current Wrangler configuration
has no Images binding, and the existing signing test configuration adds only
local D1 migrations. The Worker does not configure the affected undici-specific
interceptors, pools, or WebSocket APIs. Presence in development tooling does not
prove the exploit preconditions below are exercised. Tooling can nevertheless
contact upstream servers, so patching is preferable to accepting exposure based
on today's fixtures. No live exploit, signing call, or remote deployment was used
to determine reachability.

## Advisory mapping

Every row is **development only**, with no production lockfile reachability.
The sharp row applies to locked 0.35.2, fixed in 0.35.4. All undici rows apply to
locked 7.29.0, fixed in 7.29.1. Links point to the advisory defining the trigger,
not to an inferred production exploit.

| Advisory | GitHub alert | Severity | Development exploit precondition |
| --- | --- | --- | --- |
| [GHSA-rgj7-g3m4-5g8c](https://github.com/advisories/GHSA-rgj7-g3m4-5g8c) | 1 | high | sharp decodes untrusted HEIF/AVIF input; upstream libheif findings GHSA-g89c-p67h-r497 and GHSA-2jg2-4ch7-h545 include possible RCE under specified Linux conditions. Local image paths are not configured by this signing service. |
| [GHSA-3wwx-pv8p-q78v](https://github.com/advisories/GHSA-3wwx-pv8p-q78v) | 2 | moderate | Undici WebSocket receives a malformed compressed message after crossing its decompression limit. No such client is configured by the signing source or fixtures. |
| [GHSA-pmjh-fq2x-6v4x](https://github.com/advisories/GHSA-pmjh-fq2x-6v4x) | 11 | moderate | RetryHandler receives a truncated response followed by a non-retryable response, leaving the original body pending. No retry handler is configured by the signing source or fixtures. |
| [GHSA-r53p-7pc4-xj5r](https://github.com/advisories/GHSA-r53p-7pc4-xj5r) | 10 | low | Retry interceptor resumes a partial body and a downstream forwarder retains its original Content-Length. No such interceptor/forwarder is configured by the signing source or fixtures. |
| [GHSA-rfgv-xxqx-mfg5](https://github.com/advisories/GHSA-rfgv-xxqx-mfg5) | 9 | high | Undici WebSocket accepts an opening handshake containing an unrequested subprotocol and throws. No such client is configured by the signing source or fixtures. |
| [GHSA-3xpg-4rpp-hhhm](https://github.com/advisories/GHSA-3xpg-4rpp-hhhm) | 8 | moderate | Decompress interceptor processes an unbounded compressed upstream body. No such interceptor is configured by the signing source or fixtures. |
| [GHSA-2jfj-6hjv-fm6j](https://github.com/advisories/GHSA-2jfj-6hjv-fm6j) | 7 | moderate | Shared cache interceptor stores and replays Set-Cookie to another caller. No such cache is configured by the signing source or fixtures. |
| [GHSA-2gqq-gqf2-x968](https://github.com/advisories/GHSA-2gqq-gqf2-x968) | 6 | low | Dump interceptor receives a chunked body exceeding maxSize. No such interceptor is configured by the signing source or fixtures. |
| [GHSA-w293-vg96-wgc3](https://github.com/advisories/GHSA-w293-vg96-wgc3) | 5 | high | BalancedPool loses function-valued custom TLS/connect verification options. No such pool is configured by the signing source or fixtures. |
| [GHSA-8436-99hf-9mmv](https://github.com/advisories/GHSA-8436-99hf-9mmv) | 4 | low | Cache interceptor caches unsafe-method responses from an upstream. No such cache is configured by the signing source or fixtures. |
| [GHSA-rx4f-c7p8-82vq](https://github.com/advisories/GHSA-rx4f-c7p8-82vq) | 3 | moderate | WebSocketStream closes uncleanly while the application holds a writer lock. No such stream is configured by the signing source or fixtures. |

## Bounded remediation and custody

Use parent-scoped npm overrides under `miniflare`: sharp **0.35.4** and undici
**7.29.1**. These are patch upgrades of already-present transitive dependencies,
not new dependencies. The two installed Miniflare versions retain their pinned
workerd and Wrangler versions. Their patched sharp copies deduplicate into one
root copy, including sharp's matching native binary/libvips optional packages.
No production package entry changes.

The pool's latest published version at observation is still 0.22.0 and pins the
older Miniflare. npm's suggested pool downgrade to 0.8.30 is not an acceptable
compatible fix: it predates the current pool API. Updating only top-level
Wrangler would leave the pool's nested path affected. Scoped leaf overrides fix
both paths without a pool API migration, runtime compatibility-date change, or
unrelated direct dependency upgrade. Keep these overrides until the pool and
Wrangler both pin fixed leaves, then remove them only after repeating the audit
and repository gate.

The regenerated lockfile installs with `just setup` (`npm ci`). The final full
npm audit returns zero findings; the resolved dependency tree contains only
sharp 0.35.4 and undici 7.29.1. `just check` validates formatting, workflow lint,
source lint, typechecking, the dry-run Worker bundle, and the unchanged local
Worker test suite. Its recipe chain has no Playwright or preview server.

No Worker source, fixture, signing policy, certificate, runtime configuration,
key, or deployment changed. Tests use the existing nonsecret fixtures and
throwaway keys. No live Apple call, live signing key access, or live signing
occurred. There is no remaining exposure for the captured lockfile advisory
inventory; future upstream advisory changes and untested platforms are outside
this local evidence. GitHub alerts will not close until the root lands the
candidate and GitHub rescans the default branch.
