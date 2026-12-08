-- v12.9 draft: separated recovery custody, issuance, consumption and audit.
-- Requires v12.8. Cryptographic verification remains a trusted application obligation.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_recovery_custodian_v129','palaco_recovery_issuer_v129','palaco_recovery_consumer_v129','palaco_recovery_reader_v129','palaco_recovery_executor_v129'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'recovery role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
 END LOOP;
END $$;
CREATE FUNCTION palaco_archive_recovery.record_intent(p_signed text,p_attempt text,p_intent text,p_database text,p_registry text,p_revision bigint,p_envelope jsonb)
RETURNS TABLE(signed_intent_digest text,attempt_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF p_envelope IS NULL OR jsonb_typeof(p_envelope) IS DISTINCT FROM 'object' OR octet_length(p_envelope::text)>32768
 OR COALESCE(p_envelope->>'custodianId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(p_envelope->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_envelope->'checkpoint') IS DISTINCT FROM 'object'
 THEN RAISE EXCEPTION 'invalid intent envelope' USING ERRCODE='22023'; END IF;
 RETURN QUERY INSERT INTO palaco_archive_recovery.intents AS i
 (signed_intent_digest,attempt_id,intent_digest,database_id,registry_id,revision,envelope)
 VALUES(p_signed,p_attempt,p_intent,p_database,p_registry,p_revision,p_envelope)
 ON CONFLICT DO NOTHING RETURNING i.signed_intent_digest,i.attempt_id;
END $$;
REVOKE ALL ON SCHEMA palaco_archive_recovery FROM PUBLIC,palaco_recovery_custodian_v129,palaco_recovery_issuer_v129,palaco_recovery_consumer_v129,palaco_recovery_reader_v129,palaco_recovery_executor_v129;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_archive_recovery FROM PUBLIC,palaco_recovery_custodian_v129,palaco_recovery_issuer_v129,palaco_recovery_consumer_v129,palaco_recovery_reader_v129,palaco_recovery_executor_v129;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_archive_recovery FROM PUBLIC,palaco_recovery_custodian_v129,palaco_recovery_issuer_v129,palaco_recovery_consumer_v129,palaco_recovery_reader_v129,palaco_recovery_executor_v129;
GRANT USAGE ON SCHEMA palaco_archive_recovery TO palaco_recovery_custodian_v129,palaco_recovery_issuer_v129,palaco_recovery_consumer_v129,palaco_recovery_reader_v129,palaco_recovery_executor_v129;
GRANT SELECT ON ALL TABLES IN SCHEMA palaco_archive_recovery TO palaco_recovery_reader_v129,palaco_recovery_executor_v129;
GRANT INSERT ON palaco_archive_recovery.intents,palaco_archive_recovery.challenges,palaco_archive_recovery.receipts TO palaco_recovery_executor_v129;
GRANT CREATE ON SCHEMA palaco_archive_recovery TO palaco_recovery_executor_v129;
ALTER FUNCTION palaco_archive_recovery.record_intent(text,text,text,text,text,bigint,jsonb) OWNER TO palaco_recovery_executor_v129;
ALTER FUNCTION palaco_archive_recovery.issue(text,text,bigint,text) SECURITY DEFINER;
ALTER FUNCTION palaco_archive_recovery.issue(text,text,bigint,text) OWNER TO palaco_recovery_executor_v129;
ALTER FUNCTION palaco_archive_recovery.consume(text,text,text,jsonb) SECURITY DEFINER;
ALTER FUNCTION palaco_archive_recovery.consume(text,text,text,jsonb) OWNER TO palaco_recovery_executor_v129;
REVOKE CREATE ON SCHEMA palaco_archive_recovery FROM palaco_recovery_executor_v129;
GRANT EXECUTE ON FUNCTION palaco_archive_recovery.record_intent(text,text,text,text,text,bigint,jsonb) TO palaco_recovery_custodian_v129;
GRANT EXECUTE ON FUNCTION palaco_archive_recovery.issue(text,text,bigint,text) TO palaco_recovery_issuer_v129;
GRANT EXECUTE ON FUNCTION palaco_archive_recovery.consume(text,text,text,jsonb) TO palaco_recovery_consumer_v129;
COMMIT;
-- Provision separate login principals only after effective ACL and membership review.
-- The executor is a trusted non-login owner, not a cryptographic verifier.
