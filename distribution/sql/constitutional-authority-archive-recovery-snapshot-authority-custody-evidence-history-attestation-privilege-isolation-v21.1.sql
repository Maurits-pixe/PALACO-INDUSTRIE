-- v21.1 draft: isolated attestation history evidence custody privilege attestation roles. Requires v21.0.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_histevatt_issuer_v211','palaco_histevatt_consumer_v211','palaco_histevatt_reader_v211','palaco_histevatt_executor_v211'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'attestation history evidence custody privilege attestation role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolinherit OR rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe attestation history evidence custody privilege attestation role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_histevidence_attestation FROM PUBLIC,palaco_histevatt_issuer_v211,palaco_histevatt_consumer_v211,palaco_histevatt_reader_v211,palaco_histevatt_executor_v211;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_histevidence_attestation FROM PUBLIC,palaco_histevatt_issuer_v211,palaco_histevatt_consumer_v211,palaco_histevatt_reader_v211,palaco_histevatt_executor_v211;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_histevidence_attestation FROM PUBLIC,palaco_histevatt_issuer_v211,palaco_histevatt_consumer_v211,palaco_histevatt_reader_v211,palaco_histevatt_executor_v211;
GRANT USAGE ON SCHEMA palaco_histevidence_attestation TO palaco_histevatt_issuer_v211,palaco_histevatt_consumer_v211,palaco_histevatt_reader_v211,palaco_histevatt_executor_v211;
GRANT SELECT ON palaco_histevidence_attestation.issued,palaco_histevidence_attestation.evidence TO palaco_histevatt_reader_v211,palaco_histevatt_executor_v211;
GRANT INSERT ON palaco_histevidence_attestation.issued,palaco_histevidence_attestation.evidence TO palaco_histevatt_executor_v211;
ALTER FUNCTION palaco_histevidence_attestation.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_histevidence_attestation.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_histevidence_attestation TO palaco_histevatt_executor_v211;
ALTER FUNCTION palaco_histevidence_attestation.issue(text,text,text,bigint,text) OWNER TO palaco_histevatt_executor_v211;
ALTER FUNCTION palaco_histevidence_attestation.consume(text,text,jsonb) OWNER TO palaco_histevatt_executor_v211;
REVOKE CREATE ON SCHEMA palaco_histevidence_attestation FROM palaco_histevatt_executor_v211;
GRANT EXECUTE ON FUNCTION palaco_histevidence_attestation.issue(text,text,text,bigint,text) TO palaco_histevatt_issuer_v211;
GRANT EXECUTE ON FUNCTION palaco_histevidence_attestation.consume(text,text,jsonb) TO palaco_histevatt_consumer_v211;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
-- No login membership is provisioned. Separate effective ACL and role review required.
-- Current-head freshness and atomic succession coordination remain separate requirements.
