-- v14.5 draft: isolated snapshot authority evidence roles. Requires v14.4.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_snapauth_issuer_v145','palaco_snapauth_consumer_v145','palaco_snapauth_reader_v145','palaco_snapauth_executor_v145'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'snapshot authority role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolinherit OR rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe snapshot authority role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_snapshot_authority FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145,palaco_snapauth_executor_v145;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_snapshot_authority FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145,palaco_snapauth_executor_v145;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_snapshot_authority FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145,palaco_snapauth_executor_v145;
GRANT USAGE ON SCHEMA palaco_snapshot_authority TO palaco_snapauth_issuer_v145,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145,palaco_snapauth_executor_v145;
GRANT SELECT ON palaco_snapshot_authority.issued,palaco_snapshot_authority.evidence TO palaco_snapauth_reader_v145,palaco_snapauth_executor_v145;
GRANT INSERT ON palaco_snapshot_authority.issued,palaco_snapshot_authority.evidence TO palaco_snapauth_executor_v145;
ALTER FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_snapshot_authority TO palaco_snapauth_executor_v145;
ALTER FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) OWNER TO palaco_snapauth_executor_v145;
ALTER FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) OWNER TO palaco_snapauth_executor_v145;
REVOKE CREATE ON SCHEMA palaco_snapshot_authority FROM palaco_snapauth_executor_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) TO palaco_snapauth_issuer_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) TO palaco_snapauth_consumer_v145;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
-- No login membership is provisioned. Separate effective ACL and role review required.
-- Current-head freshness and atomic succession coordination remain separate requirements.
