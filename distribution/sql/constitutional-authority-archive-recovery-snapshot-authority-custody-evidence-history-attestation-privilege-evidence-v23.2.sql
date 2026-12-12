-- v23.2 draft: durable constitutional privilege custody attestation challenges.
-- Requires v22.4. No runtime grants. Application verifies v23.0 signatures.
BEGIN;
ALTER TABLE palaco_privilege_evidence_custody.checkpoints
 ADD CONSTRAINT privcustody_checkpoint_identity_v232 UNIQUE(database_id,registry_id,revision,entry_digest);
CREATE SCHEMA palaco_privcustody_attestation;
CREATE TABLE palaco_privcustody_attestation.issued(
 challenge text PRIMARY KEY CHECK(challenge ~ '^[a-f0-9]{64}$'),
 database_id text NOT NULL,
 registry_id text NOT NULL,
 revision bigint NOT NULL,
 head_digest text NOT NULL,
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes'),
 FOREIGN KEY(database_id,registry_id,revision,head_digest)
 REFERENCES palaco_privilege_evidence_custody.checkpoints(database_id,registry_id,revision,entry_digest)
);
CREATE TABLE palaco_privcustody_attestation.evidence(
 challenge text PRIMARY KEY REFERENCES palaco_privcustody_attestation.issued(challenge),
 report_digest text NOT NULL CHECK(report_digest ~ '^[a-f0-9]{64}$'),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object' AND octet_length(report::text)<=131072),
 recorded_at timestamptz NOT NULL,
 CHECK((report->>'challenge') IS NOT DISTINCT FROM challenge),
 CONSTRAINT privcustody_attestation_report_protocol_v232 CHECK((report->>'protocol') IS NOT DISTINCT FROM '23.0')
);
CREATE FUNCTION palaco_privcustody_attestation.immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION 'immutable constitutional privilege custody attestation evidence' USING ERRCODE='23514'; END $$;
CREATE TRIGGER immutable_issued BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_privcustody_attestation.issued
 FOR EACH STATEMENT EXECUTE FUNCTION palaco_privcustody_attestation.immutable();
CREATE TRIGGER immutable_evidence BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_privcustody_attestation.evidence
 FOR EACH STATEMENT EXECUTE FUNCTION palaco_privcustody_attestation.immutable();
CREATE FUNCTION palaco_privcustody_attestation.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'invalid challenge' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,23200));
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_privcustody_attestation.issued AS i
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE FUNCTION palaco_privcustody_attestation.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_privcustody_attestation.issued%ROWTYPE; t timestamptz;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
 THEN RAISE EXCEPTION 'invalid challenge or digest' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,23200));
 SELECT * INTO i FROM palaco_privcustody_attestation.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report) IS DISTINCT FROM 'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'protocol') IS DISTINCT FROM '23.0'
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR COALESCE(p_report->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid constitutional privilege custody attestation envelope' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(p_report))<>9 THEN RAISE EXCEPTION 'invalid report field count' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>4 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_privcustody_attestation.evidence AS e
 VALUES(p_challenge,p_digest,p_report,t)
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;
REVOKE ALL ON SCHEMA palaco_privcustody_attestation FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_privcustody_attestation FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_privcustody_attestation FROM PUBLIC;
COMMIT;
-- Historical FK binding, not current-head freshness. SQL validates envelope structure,
-- not Ed25519 signatures or report digests. Trusted role isolation and app verification
-- must precede runtime provisioning. Privileged database administrators remain trusted.
