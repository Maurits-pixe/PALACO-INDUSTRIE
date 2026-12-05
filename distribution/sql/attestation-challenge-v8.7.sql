-- v8.7 draft: one-use, expiring attestation challenge and immutable receipt.
BEGIN;
CREATE SCHEMA IF NOT EXISTS palaco_attestation_challenge;
CREATE TABLE IF NOT EXISTS palaco_attestation_challenge.issued(
 challenge text PRIMARY KEY CHECK(challenge ~ '^[a-f0-9]{64}$'),
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 issued_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz NOT NULL,
 UNIQUE(challenge,database_id),
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes')
);
CREATE TABLE IF NOT EXISTS palaco_attestation_challenge.receipts(
 challenge text PRIMARY KEY,
 database_id text NOT NULL,
 report_digest text NOT NULL CHECK(report_digest ~ '^[a-f0-9]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY(challenge,database_id) REFERENCES palaco_attestation_challenge.issued(challenge,database_id)
);
CREATE OR REPLACE FUNCTION palaco_attestation_challenge.immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION 'immutable attestation register' USING ERRCODE='23514'; END $$;
DROP TRIGGER IF EXISTS immutable_issued ON palaco_attestation_challenge.issued;
CREATE TRIGGER immutable_issued BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_attestation_challenge.issued FOR EACH STATEMENT EXECUTE FUNCTION palaco_attestation_challenge.immutable();
DROP TRIGGER IF EXISTS immutable_receipts ON palaco_attestation_challenge.receipts;
CREATE TRIGGER immutable_receipts BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_attestation_challenge.receipts FOR EACH STATEMENT EXECUTE FUNCTION palaco_attestation_challenge.immutable();
CREATE OR REPLACE FUNCTION palaco_attestation_challenge.consume(p_challenge text,p_database text,p_digest text)
RETURNS TABLE(challenge text,database_id text,report_digest text)
LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY INSERT INTO palaco_attestation_challenge.receipts AS r(challenge,database_id,report_digest)
 SELECT i.challenge,i.database_id,p_digest FROM palaco_attestation_challenge.issued i
 WHERE i.challenge=p_challenge AND i.database_id=p_database AND i.issued_at<=clock_timestamp() AND i.expires_at>clock_timestamp()
 ON CONFLICT ON CONSTRAINT receipts_pkey DO NOTHING
 RETURNING r.challenge,r.database_id,r.report_digest;
END $$;
REVOKE ALL ON SCHEMA palaco_attestation_challenge FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_attestation_challenge FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_attestation_challenge FROM PUBLIC;
COMMIT;
-- Separate restricted issuer/consumer roles and native signature verification are not provided here.
