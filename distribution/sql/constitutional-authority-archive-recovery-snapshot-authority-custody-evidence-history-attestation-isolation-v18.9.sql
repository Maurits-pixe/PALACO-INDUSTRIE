-- v18.9 draft: isolated attestation history custody evidence evidence roles. Requires v18.8.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_histatt_issuer_v189','palaco_histatt_consumer_v189','palaco_histatt_reader_v189','palaco_histatt_executor_v189'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'attestation history custody evidence role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolinherit OR rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe attestation history custody evidence role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_atthistory_attestation FROM PUBLIC,palaco_histatt_issuer_v189,palaco_histatt_consumer_v189,palaco_histatt_reader_v189,palaco_histatt_executor_v189;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_atthistory_attestation FROM PUBLIC,palaco_histatt_issuer_v189,palaco_histatt_consumer_v189,palaco_histatt_reader_v189,palaco_histatt_executor_v189;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_atthistory_attestation FROM PUBLIC,palaco_histatt_issuer_v189,palaco_histatt_consumer_v189,palaco_histatt_reader_v189,palaco_histatt_executor_v189;
GRANT USAGE ON SCHEMA palaco_atthistory_attestation TO palaco_histatt_issuer_v189,palaco_histatt_consumer_v189,palaco_histatt_reader_v189,palaco_histatt_executor_v189;
GRANT SELECT ON palaco_atthistory_attestation.issued,palaco_atthistory_attestation.evidence TO palaco_histatt_reader_v189,palaco_histatt_executor_v189;
GRANT INSERT ON palaco_atthistory_attestation.issued,palaco_atthistory_attestation.evidence TO palaco_histatt_executor_v189;
ALTER FUNCTION palaco_atthistory_attestation.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_atthistory_attestation.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_atthistory_attestation TO palaco_histatt_executor_v189;
ALTER FUNCTION palaco_atthistory_attestation.issue(text,text,text,bigint,text) OWNER TO palaco_histatt_executor_v189;
ALTER FUNCTION palaco_atthistory_attestation.consume(text,text,jsonb) OWNER TO palaco_histatt_executor_v189;
REVOKE CREATE ON SCHEMA palaco_atthistory_attestation FROM palaco_histatt_executor_v189;
GRANT EXECUTE ON FUNCTION palaco_atthistory_attestation.issue(text,text,text,bigint,text) TO palaco_histatt_issuer_v189;
GRANT EXECUTE ON FUNCTION palaco_atthistory_attestation.consume(text,text,jsonb) TO palaco_histatt_consumer_v189;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
-- No login membership is provisioned. Separate effective ACL and role review required.
-- Current-head freshness and atomic succession coordination remain separate requirements.
