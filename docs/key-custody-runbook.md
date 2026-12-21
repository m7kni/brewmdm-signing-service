# Vendor signing key custody, rotation, and recovery

This page is for the operator of a deployed signing service. It says where the vendor certificate
and key live, how to rotate them and how to rehearse recovery.

The signing private key has two controlled copies: the Workers secret named `MDM_VENDOR_PRIVATE_KEY_PEM` on your Worker, and a recovery copy in your own secret store. The Apple-issued vendor certificate is held as the `MDM_VENDOR_CERT_PEM` Workers secret, leaf only, and accompanies the same recovery record. The repository holds neither.

The WWDR G3 intermediate and the Apple root are not secrets and are not placed. They are static public certificates committed to `worker/apple-chain.ts` and pinned by SHA-256 in `worker/index.ts`, so a wrong intermediate is a reviewable diff rather than an invisible secret, and a signing attempt whose assembled chain misses either pin is refused. Cloudflare caps a text secret binding at 5 KB, 5120 bytes, and a full three-certificate chain is larger, so a single chain secret cannot be written at all. The API returns `Text binding 'MDM_VENDOR_CERT_CHAIN_PEM' is too large, its size of 5.2 kB exceeds the limit of 5.1 kB [code: 10054]`, rendering the same 5120-byte limit in decimal, and writes nothing.

Rotation is therefore one `wrangler secret put MDM_VENDOR_CERT_PEM` plus one `wrangler secret put MDM_VENDOR_PRIVATE_KEY_PEM`, both piped from your secret store so no material reaches argv or disk, followed by updating `MDM_VENDOR_SPKI_SHA256` in your deployment configuration and deploying. Record the certificate's expiry date where your alerts can use it.

Do not read, print, copy, or move either private key. Record the public key SHA-256 fingerprint when you place the key, and identify the live and recovery copies by that fingerprint, never by comparing private-key bytes. A fingerprint of the public PEM bytes and the configured pin are different digests of the same key: the pin hashes DER SubjectPublicKeyInfo. Compare like encodings.

## Certificate expiry witness

`GET /health` keeps HTTP 200 and `status: ok` for liveness. The `vendor_certificate`
field reports only a category based on the configured leaf certificate's validity
window. It is not a signing readiness check: it does not check trust, the key, or
customer access. It returns no dates or certificate details.

Verify the source with `just test test/certificate-health.spec.ts`. The Worker
suite uses generated certificates and a fixed clock to check both sides of the
warning boundary, expiry, missing metadata, and invalid metadata. The warning
window is defined in [the Worker](../worker/index.ts).

The vendor signing operator owns the alert and response. Alert on the body, not
just HTTP status: `warning` calls for planning rotation, and `expired`, `missing`,
or `invalid` calls for investigation. Treat a missing or unrecognised field as an
unavailable witness, not a healthy result. Before relying on an alert, the
operator should verify the deployed field is readable and test notification
delivery and recovery with synthetic responses. Do not change live certificate
bindings to induce a test alert. The source test does not deploy an alert or
prove delivery.

## Rotation

Schedule a signing maintenance window. The service accepts one identity,
so separate pin and secret updates temporarily refuse signing. Resume service
only after the final verification succeeds.

1. Prepare the replacement vendor certificate and key through the approved Apple process.
2. Update the recovery copy in your secret store and record its public-key fingerprint.
3. Update `MDM_VENDOR_SPKI_SHA256` in your deployment configuration for the new
   certificate, review the change and deploy it. Derive the pin from public
   material. The service refuses an identity that does not match the pin, even
   when its chain signatures are consistent. If Apple issued the certificate
   under a different intermediate or root, the pinned Apple certificates in
   source must change first, through a reviewed change to this repository.
4. Update the Workers secrets for both the key and the certificate.
5. Confirm the Workers public-key fingerprint matches the recorded fingerprint without exposing the key.
6. Perform a generated-CSR signing check and independently verify the returned plist signature and chain.
7. Record the change, fingerprint, operator, and verification result in the custody log.

Rotation is a two-place job. Updating only Workers loses recovery. Updating only the secret store makes recovery stale.

## Recovery drill

Rehearse recovery only in an isolated non-production Worker. Use a generated
vendor key and certificate chain under an explicitly reviewed test identity
policy, a separate generated customer CSR, and a synthetic verified customer and
credential. Restore only the test material and compare the public-key
fingerprints using the same encoding. Leave the production configuration, bindings and
registry untouched.

Success means that the restored test identity returns a package that passes
[independent offline verification](../README.md#verify-the-signed-package) and
that the operator can retrieve its audit row and match the SHA-256 hashes of
both the original DER CSR and the exact base64 response body, before decoding.
A liveness response or a matching fingerprint alone is not enough. This
drill proves the procedure for the test identity; it does not prove that the
production recovery copy is available or that Apple will accept a package.

If either production copy is unavailable, stop signing operations and escalate
to the designated key custodian. Do not retrieve a production key for a drill or
substitute a test identity. If both copies are lost, the existing vendor key
cannot be recovered. A new Apple vendor certificate and customer re-onboarding
are required.
