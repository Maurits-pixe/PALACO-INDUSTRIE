-- v7.1 draft: append-only challenge consumption; no authorization.
CREATE SCHEMA IF NOT EXISTS palaco_commit_challenge;
CREATE TABLE IF NOT EXISTS palaco_commit_challenge.issued(
 challenge text PRIMARY KEY CHECK(challenge ~ '^[a-f0-9]{64}$'),
 binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 UNIQUE(challenge,binding)
);
CREATE TABLE IF NOT EXISTS palaco_commit_challenge.consumed(
 challenge text PRIMARY KEY,
 binding text NOT NULL,
 FOREIGN KEY(challenge,binding) REFERENCES palaco_commit_challenge.issued(challenge,binding)
);
CREATE OR REPLACE FUNCTION palaco_commit_challenge.immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION 'challenge history immutable'; END;
$$;
DROP TRIGGER IF EXISTS immutable_issued ON palaco_commit_challenge.issued;
CREATE TRIGGER immutable_issued BEFORE UPDATE OR DELETE OR TRUNCATE
 ON palaco_commit_challenge.issued FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_commit_challenge.immutable();
DROP TRIGGER IF EXISTS immutable_consumed ON palaco_commit_challenge.consumed;
CREATE TRIGGER immutable_consumed BEFORE UPDATE OR DELETE OR TRUNCATE
 ON palaco_commit_challenge.consumed FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_commit_challenge.immutable();
REVOKE ALL ON SCHEMA palaco_commit_challenge FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_commit_challenge FROM PUBLIC;
-- Explicit restricted issuer and consumer grants required separately.
