-- v12.5 draft: retire legacy writer and separate the trusted atomic verifier principal.
-- Apply only after v12.3, during controlled maintenance with old sessions drained.
BEGIN;
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='palaco_archive_verified_writer_v125')
 THEN RAISE EXCEPTION 'verified writer role already exists; inspect provisioning'; END IF;
 CREATE ROLE palaco_archive_verified_writer_v125 NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
END $$;
REVOKE ALL ON SCHEMA palaco_constauth_archive,palaco_constitutional_authority,palaco_attestation_succession FROM palaco_archive_writer_v119;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_constauth_archive,palaco_constitutional_authority,palaco_attestation_succession FROM palaco_archive_writer_v119;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_constauth_archive FROM PUBLIC,palaco_archive_writer_v119,palaco_archive_verified_writer_v125;
GRANT USAGE ON SCHEMA palaco_constauth_archive,palaco_constitutional_authority,palaco_attestation_succession TO palaco_archive_verified_writer_v125;
GRANT SELECT ON palaco_constitutional_authority.issued,palaco_constitutional_authority.evidence,palaco_attestation_succession.checkpoints TO palaco_archive_verified_writer_v125;
GRANT EXECUTE ON FUNCTION palaco_constauth_archive.lock_snapshot(text,bigint,text) TO palaco_archive_verified_writer_v125;
GRANT EXECUTE ON FUNCTION palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb) TO palaco_archive_verified_writer_v125;
-- Reject legacy role memberships rather than silently accepting indirect access.
DO $$
BEGIN
 IF EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname='palaco_archive_writer_v119')
 THEN RAISE EXCEPTION 'legacy writer memberships must be removed before cutover'; END IF;
 IF has_function_privilege('palaco_archive_writer_v119','palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb)','EXECUTE')
 OR has_function_privilege('palaco_archive_writer_v119','palaco_constauth_archive.lock_snapshot(text,bigint,text)','EXECUTE')
 OR has_table_privilege('palaco_archive_writer_v119','palaco_constauth_archive.checkpoints','INSERT')
 OR has_any_column_privilege('palaco_archive_writer_v119','palaco_constauth_archive.checkpoints','INSERT')
 THEN RAISE EXCEPTION 'legacy archive writer privilege remains'; END IF;
END $$;
COMMIT;
-- This is role isolation, not native cryptographic enforcement.
-- Provision a dedicated login for the trusted v12.3 adapter only after independent ACL review.
-- A privileged administrator or compromised new principal is outside this boundary.
