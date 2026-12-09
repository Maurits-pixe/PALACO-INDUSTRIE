-- v23.3 draft: isolated constitutional privilege custody attestation roles. Requires v23.2.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_privatt_issuer_v233','palaco_privatt_consumer_v233','palaco_privatt_reader_v233','palaco_privatt_executor_v233'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'constitutional privilege custody attestation role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolinherit OR rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe constitutional privilege custody attestation role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_privcustody_attestation FROM PUBLIC,palaco_privatt_issuer_v233,palaco_privatt_consumer_v233,palaco_privatt_reader_v233,palaco_privatt_executor_v233;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_privcustody_attestation FROM PUBLIC,palaco_privatt_issuer_v233,palaco_privatt_consumer_v233,palaco_privatt_reader_v233,palaco_privatt_executor_v233;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_privcustody_attestation FROM PUBLIC,palaco_privatt_issuer_v233,palaco_privatt_consumer_v233,palaco_privatt_reader_v233,palaco_privatt_executor_v233;
GRANT USAGE ON SCHEMA palaco_privcustody_attestation TO palaco_privatt_issuer_v233,palaco_privatt_consumer_v233,palaco_privatt_reader_v233,palaco_privatt_executor_v233;
GRANT SELECT ON palaco_privcustody_attestation.issued,palaco_privcustody_attestation.evidence TO palaco_privatt_reader_v233,palaco_privatt_executor_v233;
GRANT INSERT ON palaco_privcustody_attestation.issued,palaco_privcustody_attestation.evidence TO palaco_privatt_executor_v233;
ALTER FUNCTION palaco_privcustody_attestation.issue(text,text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_privcustody_attestation.consume(text,text,jsonb) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_privcustody_attestation TO palaco_privatt_executor_v233;
ALTER FUNCTION palaco_privcustody_attestation.issue(text,text,text,bigint,text) OWNER TO palaco_privatt_executor_v233;
ALTER FUNCTION palaco_privcustody_attestation.consume(text,text,jsonb) OWNER TO palaco_privatt_executor_v233;
REVOKE CREATE ON SCHEMA palaco_privcustody_attestation FROM palaco_privatt_executor_v233;
GRANT EXECUTE ON FUNCTION palaco_privcustody_attestation.issue(text,text,text,bigint,text) TO palaco_privatt_issuer_v233;
GRANT EXECUTE ON FUNCTION palaco_privcustody_attestation.consume(text,text,jsonb) TO palaco_privatt_consumer_v233;
COMMIT;
-- Trusted application verifies signatures; SQL alone does not establish cryptographic trust.
-- No login membership is provisioned. Separate effective ACL and role review required.
-- Current-head freshness and atomic succession coordination remain separate requirements.
