-- v7.4 draft. Run as a trusted provisioning administrator after v7.1.
-- Group roles are intentionally NOLOGIN; provision separate login principals.
-- The gate role is trusted application code, NOT a SQL signature verifier.
BEGIN;
DO $$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_challenge_issuer_v74') THEN
  CREATE ROLE palaco_challenge_issuer_v74 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_challenge_gate_v74') THEN
  CREATE ROLE palaco_challenge_gate_v74 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_challenge_reader_v74') THEN
  CREATE ROLE palaco_challenge_reader_v74 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN
 ('palaco_challenge_issuer_v74','palaco_challenge_gate_v74','palaco_challenge_reader_v74')
 AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls)) THEN
  RAISE EXCEPTION 'unsafe existing challenge role';
 END IF;
 IF EXISTS (SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member
 WHERE r.rolname IN ('palaco_challenge_issuer_v74','palaco_challenge_gate_v74','palaco_challenge_reader_v74')) THEN
  RAISE EXCEPTION 'challenge group roles must not inherit other roles';
 END IF;
END $$;
REVOKE ALL ON SCHEMA palaco_commit_challenge FROM PUBLIC, palaco_challenge_issuer_v74,palaco_challenge_gate_v74,palaco_challenge_reader_v74;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_commit_challenge FROM PUBLIC,palaco_challenge_issuer_v74,palaco_challenge_gate_v74,palaco_challenge_reader_v74;
GRANT USAGE ON SCHEMA palaco_commit_challenge TO palaco_challenge_issuer_v74,palaco_challenge_gate_v74,palaco_challenge_reader_v74;
GRANT SELECT,INSERT ON palaco_commit_challenge.issued TO palaco_challenge_issuer_v74;
GRANT SELECT ON palaco_commit_challenge.issued,palaco_commit_challenge.consumed TO palaco_challenge_reader_v74,palaco_challenge_gate_v74;
-- PostgreSQL 17 permits MAINTAIN to lock tables in SHARE ROW EXCLUSIVE mode,
-- but MAINTAIN also permits other operations; avoid it. Instead use a
-- narrowly scoped definer function for the transaction lock.
CREATE OR REPLACE FUNCTION palaco_commit_challenge.lock_for_gate()
RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 LOCK TABLE palaco_commit_challenge.issued,palaco_commit_challenge.consumed IN SHARE ROW EXCLUSIVE MODE;
END $$;
REVOKE ALL ON FUNCTION palaco_commit_challenge.lock_for_gate() FROM PUBLIC,palaco_challenge_issuer_v74,palaco_challenge_reader_v74;
GRANT EXECUTE ON FUNCTION palaco_commit_challenge.lock_for_gate() TO palaco_challenge_gate_v74;
GRANT INSERT ON palaco_commit_challenge.consumed TO palaco_challenge_gate_v74;
COMMIT;
-- Existing legacy grants and login memberships must be audited separately.
