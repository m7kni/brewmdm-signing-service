# Run your own signing service

This guide takes you from a checkout of this repository to a signing service that your own BrewMDM
control planes can call. It covers what Apple and Cloudflare must give you first, every value and
secret the service reads, and how to check the result.

The repository ships no certificate, no key and no deployment configuration. You supply all three.

You can deploy by hand from your workstation, which is what most of this guide describes, or let
the repository's workflow deploy for you. [Deploy from the workflow](#deploy-from-the-workflow)
covers the second way. Both read the same settings.

## Who may run a signing service

You need an MDM vendor CSR signing certificate that Apple issued to your organisation. Apple's page
on the [MDM vendor CSR signing certificate](https://developer.apple.com/help/account/certificates/mdm-vendor-csr-signing-certificate)
says who may ask for one. Apple decides each request. BrewMDM cannot obtain a certificate for you
and cannot lend you its own.

Without a vendor certificate you cannot run this service. You can ask to use BrewMDM's own instance
instead: write to the address on the [BrewMDM contact page](https://brewmdm.app/contact/). BrewMDM
verifies your organisation's name and a contact before it issues a credential.

The Apple Developer Program License Agreement sets the rules for the certificate. These are the
points that decide how you run the service. The agreement controls if this page and the agreement
differ.

- You may sign only for customers whose enterprise name and individual contact you have verified,
  and you must give that record to Apple on request. The service refuses to sign without a
  verified-customer record and writes an audit row for every signing, but it does not verify
  anyone. Verifying each customer is your duty.
- If the service signs only for your own organisation, you are the customer. Record your own
  organisation and contact before you issue yourself a credential.
- Keep the vendor certificate and its private key inside the service. Do not give either to a
  control plane, a customer or a reseller, and do not place either in a product, image or bundle.
- Never generate or handle a customer's push private key. The control plane keeps it and sends
  only the certificate signing request (CSR).
- Apple may revoke a vendor certificate. Plan for what your customers do if that happens.

## What you need

| Item | Where it comes from |
| --- | --- |
| Vendor certificate, leaf only, PEM | Apple, for your organisation |
| Its private key, RSA, unencrypted PKCS#8 PEM (the first line names `PRIVATE KEY`, with no `RSA` before it) | You generated it with the request to Apple |
| A Cloudflare account with Workers, D1, R2 and Zero Trust (Access) | Cloudflare |
| A hostname on a zone in that account, such as `signing.example.com` | You |
| One dedicated, non-personal admin identity in the identity provider behind Access | Your identity provider |
| A secret store for the recovery copy of the certificate and key | You |
| Node 26, `just` and a checkout of this repository | Your workstation or pipeline |

The service builds the certificate chain from your leaf and two public Apple certificates held in
source: the Worldwide Developer Relations G3 intermediate and the Apple Root CA. Check that your
certificate was issued by that intermediate:

```sh
openssl x509 -in vendor-certificate.pem -noout -issuer
```

The issuer must be `Apple Worldwide Developer Relations Certification Authority` with `OU=G3`. A
certificate from another intermediate is refused at signing time with the stage `vendor_chain`,
and nothing is signed.

If the first line of your key file names `RSA PRIVATE KEY`, convert it. The command writes an
unencrypted key, so write it only to storage you trust and remove it when the secret is placed:

```sh
openssl pkcs8 -topk8 -nocrypt -in vendor-key.pem -out vendor-key.pkcs8.pem
```

## Create the Cloudflare resources

Install the toolchain and sign in to Cloudflare:

```sh
just setup
npx wrangler login
```

Create the registry database and the backup bucket. Keep the `database_id` that the first command
prints.

```sh
npx wrangler d1 create brewmdm-signing-service
npx wrangler r2 bucket create brewmdm-signing-service-backups
```

Give the bucket a lifecycle rule that expires objects under `backups/` after the period you choose.
Without one, a daily snapshot is kept for ever. A snapshot holds customer names, contacts and
credential digests, so keep the bucket private.

## Protect the admin route

The admin page and its API manage verified customers and credentials. Cloudflare Access guards
them, and the Worker checks the Access token again itself.

1. In Zero Trust, add a self-hosted Access application for your hostname with the path `admin`, so
   that it covers `/admin` and everything below it.
2. Give it one policy that allows exactly one identity: the dedicated admin identity. Do not allow
   a group, a domain or a second identity.
3. Note the team origin, such as `https://<team>.cloudflareaccess.com`, and the application's
   audience (AUD) tag.

Access rotates its signing keys by itself, and you have nothing to do when it does. The Worker keeps
the public keys for 5 minutes, and reads them again when a token names a key it does not have.

## Write your configuration

The default `wrangler.toml` names no deployment, and the tests hold it that way. Copy it and edit
the copy. Git ignores `wrangler.production.toml`.

```sh
cp wrangler.toml wrangler.production.toml
```

Compute the pin of your vendor certificate. It is the SHA-256 of the certificate's public key, in
lowercase hex. It is not a secret.

```sh
openssl x509 -in vendor-certificate.pem -pubkey -noout \
  | openssl pkey -pubin -outform DER \
  | openssl dgst -sha256
```

Set these in `wrangler.production.toml`:

| Setting | Value | If it is wrong or empty |
| --- | --- | --- |
| `[[routes]]` `pattern` | Your hostname. Uncomment the block | The Worker has no address |
| `database_id` | The id `wrangler d1 create` printed | The deploy is refused |
| `bucket_name` | Your backup bucket | The daily backup fails |
| `ADMIN_ACCESS_ISSUER` | Your team origin: `https`, lowercase, no trailing slash | Every admin route answers `401` |
| `ADMIN_ACCESS_AUDIENCE` | The Access application's audience tag | Every admin route answers `401` |
| `MDM_VENDOR_SPKI_SHA256` | The 64 hex characters of the pin | `/sign` answers `503` and signs nothing |
| `OTLP_EXPORT_ENDPOINT` | Optional. An OTLP/HTTP base URL for traces | No traces are exported |

Leave `workers_dev` and `preview_urls` set to `false`. A second origin for the same Worker would
sit outside Access and outside any rule you put on your hostname.

## Deploy

Apply the registry schema, then deploy. Both recipes read `wrangler.production.toml`.

```sh
just db-migrate
just deploy
```

Place the three secrets. Each command reads the value from standard input, so nothing reaches the
command line. Where you can, pipe the value straight from your secret store instead of a file.

```sh
npx wrangler secret put MDM_VENDOR_CERT_PEM --config wrangler.production.toml < vendor-certificate.pem
npx wrangler secret put MDM_VENDOR_PRIVATE_KEY_PEM --config wrangler.production.toml < vendor-key.pkcs8.pem
npx wrangler secret put ADMIN_SERVICE_EMAIL --config wrangler.production.toml < admin-identity.txt
```

`admin-identity.txt` holds the exact `email` claim of the admin identity's Access token, in the same
case, with no space or line break after it. `printf '%s' 'signing-admin@example.com' > admin-identity.txt`
writes such a file. If the value does not match the claim exactly, every admin route answers `401`.

Put the same certificate and key in your secret store as the recovery copy, and record the public
key fingerprint. [Custody, rotation and recovery](key-custody-runbook.md) explains why there are
two copies and how to rotate them.

## Deploy from the workflow

This part is optional. Skip it if you deploy by hand.

The repository holds one deploy workflow, `.github/workflows/deploy.yml`. It runs when `main`
changes and when you start it by hand from `main`. It never runs for a pull request. It applies
the registry schema and then deploys, as `just db-migrate` and `just deploy` do.

The workflow names no deployment. It reads every value from the Actions secrets of the repository it
runs in, and it writes `wrangler.production.toml` from them at run time. Until the Actions variable
`SIGNING_DEPLOY_ENABLED` is `true`, the job is skipped, which is what happens in a fork or a copy.
Once it is, a required value that is missing or malformed makes the configuration step fail, name
the secret and deploy nothing.

If you deploy by hand, leave `SIGNING_DEPLOY_ENABLED` unset in your copy and the workflow does nothing.

The deploy credential and the Worker's own secrets are not stored in GitHub. To use the workflow as it
is, you need:

- Your own copy of this repository, where you control the Actions secrets and variables.
- An OpenBao server with a KV version 2 mount named `secret`. One record in it holds the keys
  `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The token must be able to deploy the Worker
  and apply D1 migrations in your account, and no more.
- A JWT role for GitHub Actions on that server's `gha` auth method. Bind it to your repository, to
  `refs/heads/main`, to the workflow file and to GitHub-hosted runners, and give it a policy that
  reads that one record only.
- A Tailscale network that reaches the OpenBao server, with a federated identity that lets a
  GitHub Actions job from your account join as a node tagged `tag:gha`.

If you keep the deploy credential somewhere else, replace the step named "Read the deploy
credential from OpenBao" with one that exports the same two environment variables. Nothing else in
the workflow changes.

Set these as Actions secrets on the repository. They are identifiers, not credentials. Store them as
secrets because GitHub masks a secret in a log and prints a variable, and the log of a public
repository is public.

| Secret | Value |
| --- | --- |
| `TS_WIF_CLIENT_ID` | Client id of the Tailscale federated identity |
| `TS_WIF_AUDIENCE` | Audience of the Tailscale federated identity |
| `SIGNING_DEPLOY_BAO_ADDR` | The OpenBao address: `https`, host only |
| `SIGNING_DEPLOY_BAO_ROLE` | The JWT role the workflow logs in as |
| `SIGNING_DEPLOY_BAO_PATH` | Path of the record in the `secret` mount, without `data/` |
| `SIGNING_WORKER_NAME` | Name of the Worker. Keep the name of a Worker you already run, or a new one is created without your secrets |
| `SIGNING_ROUTE` | Your hostname, such as `signing.example.com` |
| `SIGNING_D1_DATABASE_NAME` | Name of the registry database |
| `SIGNING_D1_DATABASE_ID` | Its id |
| `SIGNING_R2_BUCKET` | Name of the backup bucket |
| `ADMIN_ACCESS_ISSUER` | As in [Write your configuration](#write-your-configuration) |
| `ADMIN_ACCESS_AUDIENCE` | As above |
| `MDM_VENDOR_SPKI_SHA256` | As above |

These are optional. Set all three of the trace export values or none.

| Secret | Value |
| --- | --- |
| `SIGNING_LOG_DESTINATION` | Name of a Workers Logs destination. Without it, logs stay in Workers Logs |
| `SIGNING_OTLP_ENDPOINT` | OTLP/HTTP base URL for traces |
| `SIGNING_SECRETS_STORE_ID` | Id of the Secrets Store that holds the collector's authorisation |
| `SIGNING_OTLP_SECRET_NAME` | Name of that secret in the store |

Then set the Actions variable `SIGNING_DEPLOY_ENABLED` to `true`. It is the only variable the workflow
reads. The log shows it, and it holds nothing else.

The workflow never places the three Worker secrets. Place them by hand as in [Deploy](#deploy),
after the first run has created the Worker. Until they are set, `/sign` answers `503`.

The same names work as environment variables on a workstation. Export them and run `just production-config` to write
`wrangler.production.toml`, then deploy by hand.

The deploy step runs `wrangler` with `WRANGLER_LOG` set to `warn`, so its log shows warnings and
errors but not the list of bindings or the version id. `wrangler` cuts long values short in that
list, and GitHub masks only a whole value. To see the deployed version, use the Cloudflare dashboard
or `npx wrangler deployments list --config wrangler.production.toml`.

A log written before you moved a value from a variable to a secret still shows it. Delete those runs
before you make a repository public.

## Check the service

1. `curl -fsS https://signing.example.com/health` answers
   `{"status":"ok","vendor_certificate":"healthy"}`. `missing` or `invalid` means the certificate
   secret is absent or is not a PEM certificate.
2. Open `https://signing.example.com/admin` as the admin identity. Then try another identity and
   confirm that it is refused.
3. On the admin page, verify a customer, then choose **Issue credential** on its row. The credential
   stays in its own panel until you dismiss it or leave the page. The registry keeps only its digest.
4. Sign a throwaway request. Put the credential in a header file so that it does not reach the
   command line:

```sh
openssl req -new -newkey rsa:2048 -nodes -keyout test.key -subj "/CN=signing test" \
  -outform DER -out test.csr.der
printf 'Authorization: Bearer %s\n' "$(cat credential.txt)" > signing-headers.txt
curl -fsS -X POST https://signing.example.com/sign \
  -H @signing-headers.txt \
  -H "Content-Type: application/pkcs10" \
  --data-binary @test.csr.der \
  -o signed-request.b64
```

The answer is an upload file for the Apple Push Certificates Portal, not a push certificate. The
[README](../README.md#verify-the-signed-package) says how to verify it offline. Each successful
signing writes one audit row and counts towards the credential's quota of 5 signings in any 24
hours.

BrewMDM's [signing contract](https://docs.brewmdm.app/brewmdm-control-plane/guide/self-hosting/signing-service/)
says what a control plane sends and accepts, and gives the command of a conformance test. The test
needs a checkout of the control plane repository. If you have one, run the test against your endpoint
before you point a control plane at it.

## Connect a control plane

In the control plane's console, an Owner saves your endpoint, `https://signing.example.com/sign`,
as the push certificate signing endpoint under **Settings, Features**. The control plane reads the
credential from the file its own self-hosting guide names. Issue one credential for each control
plane, so that you can revoke one without the others.

## The signing call

| Part | Value |
| --- | --- |
| Method and path | `POST /sign` |
| `Content-Type` | `application/pkcs10` |
| `Authorization` | `Bearer bmv1.<id>.<secret>`, as the admin page issued it |
| Body | A DER PKCS#10 request with an RSA 2048 key, signed with SHA-256, at most 16384 bytes |

A successful call answers `200` with `Content-Type: text/plain`. The body is one line of base64, at
most 65536 bytes: the upload file.

A refusal carries its code in the `Error-Code` header, and a sentence for a person in the body.
Decide on the status or the code. The sentences can change.

| Status | `Error-Code` | Cause |
| --- | --- | --- |
| `400` | `invalid_certificate_request` | The body is not an acceptable certificate request |
| `401` | `credential_refused` | The credential is missing, malformed, unknown, revoked or expired, or its customer is revoked. The answer does not say which |
| `401` | `lifetime_limit_reached` | The credential has signed as often as its lifetime limit allows. Issue a new one |
| `405` | `method_not_allowed` | The method is not `POST` |
| `413` | `request_too_large` | The body is larger than 16384 bytes |
| `415` | `unsupported_media_type` | The `Content-Type` is not `application/pkcs10` |
| `429` | `signing_quota_reached` | The credential has reached its signing quota for the window. `Retry-After` gives the seconds until it can sign again |
| `503` | `signing_unavailable` | The service could not sign. The log line `signing failed` names the stage |

## Limit who can reach it

Every caller of `/sign` needs a credential, and each credential has a quota. That limits what a
stolen credential can do. It does not limit how often anyone can call. Add a rate limiting rule
for `/sign` on your hostname. If your control planes call from known addresses, allow only those.

## Operate it

- **Expiry.** `GET /health` reports `warning` in the last 30 days of the vendor certificate and
  `expired` after it. Alert on the body, not only on the status code.
- **Failures.** A `503` from `/sign` logs `signing failed` with a `stage`. The
  [telemetry reference](telemetry.md) lists the stages. `vendor_identity` also covers a pin that is
  empty or malformed. `secrets_missing` means the certificate or key secret is not set.
- **Backups.** A daily job writes `backups/YYYY-MM-DD.json` to the bucket. **Back up now** on the
  admin page does the same on demand, replacing that day's file, and `just db-export <path>` writes a
  SQL export to a local file. For each SQL archive, record its SHA-256 and the three table counts
  while writes are paused. See [Restore the registry](#restore-the-registry).
- **Audit.** `GET /admin/api/export` returns every record, with every signing. Audit rows cannot be
  changed or deleted.
- **Listings.** `GET /admin/api/customers`, `/admin/api/credentials` and `/admin/api/audits` return
  pages of 100 records, newest first, as `{"items": [...], "next_cursor": "..."}`. Pass
  `next_cursor` back as `?cursor=` to get the next, older page. It is `null` on the last page.
- **Admin errors.** An invalid field answers `400` and the body names each bad field and what it
  accepts. A record that is already revoked answers `409`, and one that does not exist `404`.
- **Updates.** Pull the new revision, compare `wrangler.toml` with your copy, then run
  `just db-migrate` and `just deploy`. Apply the schema before the code. With the workflow, a
  change to `main` does both.
- **Rotation and recovery.** See [custody, rotation and recovery](key-custody-runbook.md).

## Restore the registry

Stop signing, admin writes and scheduled backups first. Preserve the damaged database and any
later audit records. A restore can lose signings, undo revocations and reset usage limits.
Rolling back the Worker changes code only. The workflow applies forward migrations before it
publishes code. A failed deployment or rollback leaves those schema changes and all data in D1.
Check that the Worker you intend to run can use the recovered schema.

For recent damage to an existing database, prefer [D1 Time Travel](https://developers.cloudflare.com/d1/reference/time-travel/)
if you need a consistent point just before the incident. The window is 7 days on Workers Free
and 30 days on Workers Paid. Check the available bookmark and preserve the current state before
confirming an in-place rewind. It replaces the whole database, including migration history.
For a missing database, older recovery point or separate copy, use one of the files below.

Use a private workstation and an encrypted directory outside the checkout for files and logs.
Set `umask 077`. Never display rows, send SQL to a shared terminal or paste import errors into
logs or tickets. Rehearse only with synthetic records: `just test` runs both paths against local
databases without a deployment.

### Prepare an empty destination

Create a new, unbound D1 database in the dashboard. Use a separate checkout with the same
migrations as the backup and the restore recipe below. Run `just setup` and copy `wrangler.toml`
to `wrangler.production.toml`.
Set only `database_name` and `database_id` for `REGISTRY` to the **new** database. Check both
against the dashboard before each confirmation. Keep the live configuration unchanged. Use one
source below, never both. If any step fails, keep the destination offline and start with another
empty database. Never overwrite rows or disable the audit triggers.

### From a daily snapshot

Download the original `backups/YYYY-MM-DD.json` bytes from R2. Record the object's `sha256`
custom metadata and the three counts. The admin export lacks credential digests and cannot
replace this file. Apply the migrations to the new database, then generate and import the inserts:

```sh
just db-migrate
just db-restore-sql /private/path/backup.json '<sha256-from-metadata>' /private/path/restore.sql
npx wrangler d1 execute REGISTRY --remote --config wrangler.production.toml --file /private/path/restore.sql
```

Stop on any error. The converter checks the checksum, version 2 layout and row counts. It creates
an owner-only file and refuses to replace one. The SQL requires empty tables and inserts customers
before credentials, then audits. It preserves the original digests, not plaintext bearers.

### From a SQL export

Use a trusted full `just db-export` file. Verify it against your archive checksum and use the
counts recorded at export. **Do not migrate first.** The export includes schema, rows and
triggers. Import the file intact so parent rows precede credentials.

```sh
npx wrangler d1 execute REGISTRY --remote --config wrangler.production.toml --file /private/path/export.sql
```

### Check before switching

In the new database's D1 console, compare the three totals with the backup. Expect zero orphans
and both `signing_audits_no_update` and `signing_audits_no_delete` with their original abort
conditions. Check the migration history against the backup release.

```sql
SELECT (SELECT count(*) FROM verified_customers) AS customers,
       (SELECT count(*) FROM signing_credentials) AS credentials,
       (SELECT count(*) FROM signing_audits) AS audits;
SELECT count(*) AS orphans FROM signing_credentials c
LEFT JOIN verified_customers v ON v.id = c.customer_id WHERE v.id IS NULL;
SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = 'signing_audits';
SELECT name FROM d1_migrations ORDER BY id;
```

Keep signing off if anything differs. Account for every later signing and revocation before
switching. Apply any newer migrations to the replacement, then update the deployment's `REGISTRY`
binding and redeploy. Check the service before resuming traffic and backups. Remove temporary
copies securely and retain the original archive under your backup policy.
