-- v16.7 draft: isolated archive custody attestation evidence roles. Requires v16.6.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_archatt_issuer_v167','palaco_archatt_consumer_v167','palaco_archatt_reader_v167','palaco_archatt_executor_v167'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'archive custody attestation role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolinherit OR rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe archive custody attestation role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_autharchive_attestation FROM PUBLIC,palaco_archatt_issuer_v167,palaco_archatt_consumer_v167,palaco_archatt_reader_v167,palaco_archatt_executor_v167;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_autharchive_attestation FROM PUBLIC,palaco_archatt_issuer_v167,palaco_archatt_consumer_v167,palaco_archatt_reader_v167,palaco_archatt_executor_v167;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_autharchive_attestation FROM PUBLIC,palaco_archatt_issuer_v167,palaco_archatt_consumer_v167,palaco_archatt_reader_v167,palaco_archatt_executor_v167;
GRANT USAGE ON SCHEMA palaco_autharchive_attestation TO palaco_archatt_issuer_v167,palaco_archatt_consumer_v167,palaco_archatt_reader_v167,palaco_archatt_executor_v167;
GRANT SELECT ON palaco_autharchive_attestation.issued,palaco_autharchive_attestation.evidence TO palaco_archatt_reader_v167,palaco_archatt_executor_v167;
GRANT INSERT ON palaco_autharchive_attestation.issued,palaco_autharchive_attestation.evidence TO palaco_archatt_executor_v167;
ALTER FUNCTION palaco_autharchive_attestation.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_autharchive_attestation.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_autharchive_attestation TO palaco_archatt_executor_v167;
ALTER FUNCTION palaco_autharchive_attestation.issue(text,text,text,bigint,text) OWNER TO palaco_archatt_executor_v167;
ALTER FUNCTION palaco_autharchive_attestation.consume(text,text,jsonb) OWNER TO palaco_archatt_executor_v167;
REVOKE CREATE ON SCHEMA palaco_autharchive_attestation FROM palaco_archatt_executor_v167;
GRANT EXECUTE ON FUNCTION palaco_autharchive_attestation.issue(text,text,text,bigint,text) TO palaco_archatt_issuer_v167;
GRANT EXECUTE ON FUNCTION palaco_autharchive_attestation.consume(text,text,jsonb) TO palaco_archatt_consumer_v167;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
-- No login membership is provisioned. Separate effective ACL and role review required.
-- Current-head freshness and atomic succession coordination remain separate requirements.
