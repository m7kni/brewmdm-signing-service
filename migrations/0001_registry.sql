PRAGMA foreign_keys = ON;

CREATE TABLE verified_customers (
  id TEXT PRIMARY KEY,
  enterprise_name TEXT NOT NULL,
  contact_name TEXT NOT NULL,
  contact_email TEXT NOT NULL,
  verified_by TEXT NOT NULL,
  verified_at TEXT NOT NULL,
  revoked_at TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE signing_credentials (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL REFERENCES verified_customers(id),
  credential_digest TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL DEFAULT (datetime('now')),
  revoked_at TEXT
);

CREATE INDEX signing_credentials_active_lookup
  ON signing_credentials(id, credential_digest)
  WHERE revoked_at IS NULL;

CREATE TABLE signing_audits (
  id TEXT PRIMARY KEY,
  customer_id TEXT NOT NULL,
  credential_id TEXT NOT NULL,
  enterprise_name TEXT NOT NULL,
  contact_name TEXT NOT NULL,
  contact_email TEXT NOT NULL,
  verified_by TEXT NOT NULL,
  verified_at TEXT NOT NULL,
  csr_sha256 TEXT NOT NULL,
  artifact_sha256 TEXT NOT NULL,
  chain_fingerprint TEXT NOT NULL,
  chain_version TEXT NOT NULL,
  signed_at TEXT NOT NULL
);

CREATE INDEX signing_audits_signed_at ON signing_audits(signed_at DESC);

CREATE TRIGGER signing_audits_no_update
BEFORE UPDATE ON signing_audits
BEGIN
  SELECT RAISE(ABORT, 'signing audits are immutable');
END;

CREATE TRIGGER signing_audits_no_delete
BEFORE DELETE ON signing_audits
BEGIN
  SELECT RAISE(ABORT, 'signing audits are immutable');
END;
