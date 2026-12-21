ALTER TABLE verified_customers
  ADD COLUMN eligibility_category TEXT NOT NULL DEFAULT 'enterprise'
  CHECK (eligibility_category IN ('enterprise', 'education', 'government'));

ALTER TABLE verified_customers
  ADD COLUMN verification_notes TEXT NOT NULL DEFAULT '';

ALTER TABLE signing_credentials
  ADD COLUMN expires_at TEXT;

ALTER TABLE signing_credentials
  ADD COLUMN max_uses INTEGER CHECK (max_uses IS NULL OR max_uses > 0);

ALTER TABLE signing_audits
  ADD COLUMN eligibility_category TEXT NOT NULL DEFAULT 'enterprise';

CREATE INDEX signing_audits_credential_signed_at
  ON signing_audits(credential_id, signed_at);
