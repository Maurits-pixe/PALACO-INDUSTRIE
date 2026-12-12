-- v9.1 draft: atomic report archive; trusted consumer verifies Ed25519.
BEGIN;
CREATE TABLE IF NOT EXISTS palaco_attestation_challenge.evidence(
 challenge text PRIMARY KEY REFERENCES palaco_attestation_challenge.receipts(challenge),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object' AND octet_length(report::text)<=131072),
 CHECK((report->>'challenge') IS NOT DISTINCT FROM challenge)
);
DROP TRIGGER IF EXISTS immutable_evidence ON palaco_attestation_challenge.evidence;
CREATE TRIGGER immutable_evidence BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_attestation_challenge.evidence
 FOR EACH STATEMENT EXECUTE FUNCTION palaco_attestation_challenge.immutable();
REVOKE ALL ON palaco_attestation_challenge.evidence FROM PUBLIC,palaco_attest_issuer_v89,palaco_attest_consumer_v89,palaco_attest_reader_v89,palaco_attest_executor_v89;
GRANT SELECT ON palaco_attestation_challenge.evidence TO palaco_attest_reader_v89,palaco_attest_executor_v89;
GRANT INSERT ON palaco_attestation_challenge.evidence TO palaco_attest_executor_v89;
CREATE OR REPLACE FUNCTION palaco_attestation_challenge.consume_with_evidence(p_challenge text,p_database text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,database_id text,report_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF p_report IS NULL OR jsonb_typeof(p_report)<>'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'challenge') IS DISTINCT FROM p_challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM p_database
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid attestation envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>4 THEN RAISE EXCEPTION 'invalid row count' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM palaco_attestation_challenge.consume(p_challenge,p_database,p_digest);
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO palaco_attestation_challenge.evidence VALUES(p_challenge,p_report);
 RETURN QUERY SELECT p_challenge,p_database,p_digest;
END $$;
GRANT CREATE ON SCHEMA palaco_attestation_challenge TO palaco_attest_executor_v89;
ALTER FUNCTION palaco_attestation_challenge.consume_with_evidence(text,text,text,jsonb) OWNER TO palaco_attest_executor_v89;
REVOKE CREATE ON SCHEMA palaco_attestation_challenge FROM palaco_attest_executor_v89;
REVOKE ALL ON FUNCTION palaco_attestation_challenge.consume_with_evidence(text,text,text,jsonb) FROM PUBLIC,palaco_attest_issuer_v89,palaco_attest_reader_v89;
REVOKE EXECUTE ON FUNCTION palaco_attestation_challenge.consume(text,text,text) FROM palaco_attest_consumer_v89;
GRANT EXECUTE ON FUNCTION palaco_attestation_challenge.consume_with_evidence(text,text,text,jsonb) TO palaco_attest_consumer_v89;
COMMIT;
