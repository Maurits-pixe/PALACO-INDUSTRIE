-- v8.9 draft: restricted issue and consume entrypoints.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_attest_issuer_v89','palaco_attest_consumer_v89','palaco_attest_reader_v89','palaco_attest_executor_v89'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',n);
  END IF;
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe attestation role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_attestation_challenge FROM PUBLIC,palaco_attest_issuer_v89,palaco_attest_consumer_v89,palaco_attest_reader_v89,palaco_attest_executor_v89;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_attestation_challenge FROM PUBLIC,palaco_attest_issuer_v89,palaco_attest_consumer_v89,palaco_attest_reader_v89,palaco_attest_executor_v89;
GRANT USAGE ON SCHEMA palaco_attestation_challenge TO palaco_attest_issuer_v89,palaco_attest_consumer_v89,palaco_attest_reader_v89,palaco_attest_executor_v89;
GRANT SELECT ON ALL TABLES IN SCHEMA palaco_attestation_challenge TO palaco_attest_reader_v89,palaco_attest_executor_v89;
GRANT INSERT ON palaco_attestation_challenge.issued,palaco_attestation_challenge.receipts TO palaco_attest_executor_v89;
CREATE OR REPLACE FUNCTION palaco_attestation_challenge.issue(p_challenge text,p_database text)
RETURNS TABLE(challenge text,database_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz:=clock_timestamp();
BEGIN
 RETURN QUERY INSERT INTO palaco_attestation_challenge.issued AS i(challenge,database_id,issued_at,expires_at)
 VALUES(p_challenge,p_database,t,t+interval '10 minutes')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge,i.database_id;
END $$;
ALTER FUNCTION palaco_attestation_challenge.consume(text,text,text) SECURITY DEFINER;
GRANT CREATE ON SCHEMA palaco_attestation_challenge TO palaco_attest_executor_v89;
ALTER FUNCTION palaco_attestation_challenge.issue(text,text) OWNER TO palaco_attest_executor_v89;
ALTER FUNCTION palaco_attestation_challenge.consume(text,text,text) OWNER TO palaco_attest_executor_v89;
REVOKE CREATE ON SCHEMA palaco_attestation_challenge FROM palaco_attest_executor_v89;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_attestation_challenge FROM PUBLIC,palaco_attest_issuer_v89,palaco_attest_consumer_v89,palaco_attest_reader_v89;
GRANT EXECUTE ON FUNCTION palaco_attestation_challenge.issue(text,text) TO palaco_attest_issuer_v89;
GRANT EXECUTE ON FUNCTION palaco_attestation_challenge.consume(text,text,text) TO palaco_attest_consumer_v89;
COMMIT;
-- Trusted application verifies signatures; consumer is not a native cryptographic verifier.
