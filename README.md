# BrewMDM signing service - sign Apple MDM push certificate requests

[![CI](https://github.com/m7kni/brewmdm-signing-service/actions/workflows/ci.yml/badge.svg)](https://github.com/m7kni/brewmdm-signing-service/actions/workflows/ci.yml)
[![BrewMDM](https://img.shields.io/badge/BrewMDM-brewmdm.app-003f40?style=flat)](https://brewmdm.app)
[![Cloudflare Workers](https://img.shields.io/badge/Cloudflare%20Workers-TypeScript-003f40?style=flat)](wrangler.toml)
[![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-OTLP-003f40?style=flat)](docs/telemetry.md)
[![Licence: AGPL-3.0](https://img.shields.io/badge/licence-AGPL--3.0-003f40?style=flat)](LICENSE)

Self-hosted Cloudflare Worker that signs Apple MDM push certificate requests for [BrewMDM](https://brewmdm.app/).
The Worker uses the operator's Apple MDM vendor certificate to turn a certificate signing request
(CSR) into a file for the Apple Push Certificates Portal. The portal issues the push certificate.

The control plane sends only the DER PKCS#10 request and keeps its own Apple Push Notification
service (APNs) private key. The signing service holds the vendor certificate and key separately
from the control plane. Cloudflare D1 stores verified-customer records and an immutable audit row
for each signing.

To deploy the Worker, supply an MDM vendor signing certificate issued by Apple to your organisation,
along with its private key and your deployment configuration. Follow the
[self-hosting guide](docs/self-hosting.md) for the prerequisites and setup.
BrewMDM operates an instance for verified customers. Use the
[BrewMDM contact page](https://brewmdm.app/contact/) to ask for access.

## Architecture

![BrewMDM signing service architecture. A BrewMDM customer, who keeps the push private key, sends a DER certificate signing request with a bearer credential to POST /sign on your signing hostname, a Cloudflare Worker. The Worker signs and checks its own signature with the vendor key and certificate held in Workers secrets. It verifies the customer and writes an audit row in Cloudflare D1, then returns a signed plist as one line of base64. The customer uploads that plist to the Apple Push Certificates Portal. An operator signed in through Cloudflare Access uses GET and POST requests under /admin. The Worker writes backup snapshots to Cloudflare R2 every day and when the operator asks.](docs/assets/diagrams/signing-flow.svg)

| Surface | Auth | Purpose |
| --- | --- | --- |
| `POST /sign` | Customer bearer credential | Validates a DER PKCS#10 CSR, signs with the configured vendor certificate under the pinned Apple chain, inserts an immutable D1 audit row, and returns a one-line base64 XML plist. |
| `GET /admin`, `/admin/api/*` | Cloudflare Access JWT (`ADMIN_SERVICE_EMAIL`) | Manages verified-customer records and credentials, retrieves signing audits, exports the registry, and triggers on-demand R2 backups. |
| `GET /health` | None | Reports Worker liveness and a coarse leaf-certificate expiry category; see the [custody runbook](docs/key-custody-runbook.md#certificate-expiry-witness). |
| Cron `0 3 * * *` | Internal trigger | Writes a daily JSON snapshot of the D1 registry to the R2 bucket bound as `BACKUPS`. |

## Quick start

Install dependencies and run the local verification suite:

```sh
just setup
just check-fast
```

Run the full repository gate (including Wrangler bundle dry-run) with `just check`, or run focused checks with `just typecheck`, `just test`, and `just build`. The gate needs no certificate, no secret and no Cloudflare account.

To deploy your own instance, follow [Run your own signing service](docs/self-hosting.md). Once it is running, a customer signs a DER PKCS#10 CSR with an issued bearer credential. The header file keeps the credential off the command line:

```sh
curl -fsS -X POST https://signing.example.com/sign \
  -H @signing-headers.txt \
  -H "Content-Type: application/pkcs10" \
  --data-binary @push.csr.der \
  -o signed-csr.b64
```

Upload `signed-csr.b64` to the Apple Push Certificates Portal to obtain the customer's APNs push certificate.

## Who can sign

`POST /sign` accepts a raw DER PKCS#10 request with `Content-Type: application/pkcs10` and a canonical customer bearer credential. A credential authorises signing only while it and the customer verification are both active, before any configured `expires_at`, below any configured `max_uses`, and within the rolling per-credential signing quota (`429` with `Retry-After` when exceeded). Each refusal carries a stable [error code](docs/self-hosting.md#the-signing-call). An operator verifies the enterprise (recording its Attachment 10 eligibility category: `enterprise`, `education`, or `government`) and named contact before recording that verification. The Worker checks the record; it does not perform the customer verification itself. That duty belongs to whoever runs the service.

`/admin` is for the dedicated service identity, not for customers. Cloudflare Access protects the route, and the Worker independently validates the Access JWT against the configured issuer and audience and requires the exact configured identity. The admin route manages verified-customer records and their credentials, lets the operator retrieve immutable signing audits, and serves a digest-free registry snapshot at `GET /admin/api/export`. It shows a new credential once, until the operator dismisses it, and keeps only its digest in the registry. The page and the listing routes show 100 records at a time; the export has them all.

## Verify the signed package

A successful response is a one-line base64-encoded XML plist for the Apple Push Certificates Portal. It is an upload package, not an Apple-issued push certificate. The [Worker](worker/index.ts) verifies the CSR, checks the certificate chain against its identity policy (the configured vendor pin and the pinned Apple certificates), and verifies the signature after decoding the final package. It returns the package only after exactly one audit row is inserted, with customer verification and credential status checked again at that insert.

For an independent offline check, decode the plist and compare its embedded CSR bytes with the original DER. Verify the RSA PKCS#1 v1.5 SHA-256 signature over those DER bytes with the leaf public key. Check the chain and expected signing identity against trusted public material obtained separately from the package. A valid signature under a key supplied in the same package is not proof of the expected identity. [Worker tests](test/worker.spec.ts) specify a generated signing flow with an audit check and a bit-flip control. They do not prove Apple portal acceptance.

## Service operation

A deployment reads its own configuration from `wrangler.production.toml`, a copy of [the default configuration](wrangler.toml) that Git ignores. The default names no deployment, and a test keeps it that way. Apply migrations (`just db-migrate`) before deployment, and use `just db-export <path>` or `GET /admin/api/export` for on-demand audit exports. A daily cron (`0 3 * * *`) snapshots the registry into the R2 bucket bound as `BACKUPS` under `backups/YYYY-MM-DD.json`; set a lifecycle rule on the bucket to expire old snapshots (`POST /admin/api/backup` triggers the same backup on demand). The Worker has no workers.dev or preview URL and serves only the hostname you route to it.

One workflow, [`deploy.yml`](.github/workflows/deploy.yml), deploys the instance that the repository's secrets describe. It runs when `main` changes or on a manual run from `main`, never for a pull request. It names no deployment itself, and a repository that has not switched it on, such as a fork, deploys nothing. You can use it with your own values or ignore it and deploy by hand: [the setup guide](docs/self-hosting.md#deploy-from-the-workflow) covers both.

Logs go to Workers Logs. Traces are exported over OTLP/HTTP only when you configure an endpoint (see the [telemetry reference](docs/telemetry.md)).

`GET /health` reports liveness, not signing readiness. A healthy certificate expiry witness does not prove the chain or key is usable, the customer credential is active, or the audit store can commit. See the [custody runbook](docs/key-custody-runbook.md#certificate-expiry-witness) for alert interpretation and [recovery principles](docs/key-custody-runbook.md#recovery-drill).

## Changing the admin identity

1. Prepare a dedicated, non-personal identity in the existing Access identity provider. Use its exact signed JWT `email` claim, not a display name, alias list or Cloudflare Access service-token client ID.
2. For the approved cutover, restrict the existing `/admin` Access policy to that single identity. Keep the existing Access application, issuer and audience. Do not allow a group, domain or second identity as a fallback.
3. Set the Worker secret binding `ADMIN_SERVICE_EMAIL` from operator custody for the new Worker version. Use one ASCII email address, with the same case as the signed claim and no whitespace. Do not commit the value or include it in logs or change records.
4. Before resuming admin work, check a read-only admin route as the approved identity and verify a different identity is refused. If the cutover cannot be verified, keep admin access closed rather than restoring or widening the personal grant.

Without a matching, valid `ADMIN_SERVICE_EMAIL`, and without `ADMIN_ACCESS_ISSUER` and `ADMIN_ACCESS_AUDIENCE`, all admin routes refuse access, including credential issuance. Customer requests to `/sign` do not use these bindings.

## About BrewMDM

[BrewMDM](https://brewmdm.app/) is an open-source, self-hosted MDM for Mac, iPhone and iPad with Homebrew management built in. It is pre-release. See [what is built and what is planned](https://brewmdm.app/features/) and the [other BrewMDM repositories](https://github.com/brewmdm).

## Licence

GNU Affero General Public License, version 3. See [LICENSE](LICENSE) and [NOTICE](NOTICE). If you change the code and run it as a service for others, the licence requires you to offer those users your source. The licence covers this code. It grants nothing from Apple: a vendor signing certificate and the terms for using it come from Apple alone.
