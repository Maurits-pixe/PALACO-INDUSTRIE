-- v21.6 draft: one-way protocol cutover. Requires v21.0/v21.1/v21.3.
-- Quiesce all callers before migration; preserve historical evidence and ACLs.
BEGIN;
LOCK TABLE palaco_histevidence_attestation.issued,palaco_histevidence_attestation.evidence IN ACCESS EXCLUSIVE MODE;
ALTER TABLE palaco_histevidence_attestation.issued ADD COLUMN protocol text NOT NULL DEFAULT '20.8' CHECK(protocol IN ('20.8','21.5'));
ALTER TABLE palaco_histevidence_attestation.evidence ADD COLUMN protocol text NOT NULL DEFAULT '20.8' CHECK(protocol IN ('20.8','21.5'));
-- The v21.0 draft defines this exact constraint name. Missing constraint aborts migration.
ALTER TABLE palaco_histevidence_attestation.evidence DROP CONSTRAINT histevidence_attestation_report_protocol_v210;
ALTER TABLE palaco_histevidence_attestation.issued ADD CONSTRAINT histevidence_attestation_protocol_identity_v216 UNIQUE(challenge,protocol);
ALTER TABLE palaco_histevidence_attestation.evidence ADD CONSTRAINT histevidence_attestation_protocol_binding_v216 FOREIGN KEY(challenge,protocol) REFERENCES palaco_histevidence_attestation.issued(challenge,protocol);
ALTER TABLE palaco_histevidence_attestation.evidence ADD CONSTRAINT histevidence_attestation_report_protocol_v216 CHECK((report->>'protocol') IS NOT DISTINCT FROM protocol);
ALTER TABLE palaco_histevidence_attestation.issued ALTER COLUMN protocol DROP DEFAULT;
ALTER TABLE palaco_histevidence_attestation.evidence ALTER COLUMN protocol DROP DEFAULT;
CREATE OR REPLACE FUNCTION palaco_histevidence_attestation.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; latest_revision bigint; latest_digest text;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'invalid challenge' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,21000));
 IF p_database IS NULL OR p_registry IS NULL OR p_revision IS NULL OR p_head IS NULL THEN
  RAISE EXCEPTION 'missing checkpoint identity' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_database,p_registry)::text,20200));
 SELECT c.revision,c.entry_digest INTO latest_revision,latest_digest
 FROM palaco_histatt_evidence_custody.checkpoints c
 WHERE c.database_id=p_database AND c.registry_id=p_registry ORDER BY c.revision DESC LIMIT 1;
 IF NOT FOUND OR latest_revision IS DISTINCT FROM p_revision OR latest_digest IS DISTINCT FROM p_head THEN RETURN; END IF;
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_histevidence_attestation.issued AS i
 (challenge,database_id,registry_id,revision,head_digest,issued_at,expires_at,protocol)
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes','21.5')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE OR REPLACE FUNCTION palaco_histevidence_attestation.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_histevidence_attestation.issued%ROWTYPE; t timestamptz; latest_revision bigint; latest_digest text;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
 THEN RAISE EXCEPTION 'invalid challenge or digest' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,21000));
 SELECT * INTO i FROM palaco_histevidence_attestation.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF i.protocol IS DISTINCT FROM '21.5' THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report) IS DISTINCT FROM 'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'protocol') IS DISTINCT FROM '21.5'
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR COALESCE(p_report->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid archive custody attestation envelope' USING ERRCODE='22023'; END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(p_report))<>9 THEN RAISE EXCEPTION 'invalid report field count' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>5 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(i.database_id,i.registry_id)::text,20200));
 SELECT c.revision,c.entry_digest INTO latest_revision,latest_digest
 FROM palaco_histatt_evidence_custody.checkpoints c
 WHERE c.database_id=i.database_id AND c.registry_id=i.registry_id ORDER BY c.revision DESC LIMIT 1;
 IF NOT FOUND OR latest_revision IS DISTINCT FROM i.revision OR latest_digest IS DISTINCT FROM i.head_digest THEN RETURN; END IF;
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_histevidence_attestation.evidence AS e
 (challenge,report_digest,report,recorded_at,protocol)
 VALUES(p_challenge,p_digest,p_report,t,'21.5')
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;
REVOKE ALL ON FUNCTION palaco_histevidence_attestation.issue(text,text,text,bigint,text) FROM PUBLIC,palaco_histevatt_consumer_v211,palaco_histevatt_reader_v211;
REVOKE ALL ON FUNCTION palaco_histevidence_attestation.consume(text,text,jsonb) FROM PUBLIC,palaco_histevatt_issuer_v211,palaco_histevatt_reader_v211;
GRANT EXECUTE ON FUNCTION palaco_histevidence_attestation.issue(text,text,text,bigint,text) TO palaco_histevatt_issuer_v211;
GRANT EXECUTE ON FUNCTION palaco_histevidence_attestation.consume(text,text,jsonb) TO palaco_histevatt_consumer_v211;
COMMIT;
-- Historical v20.8 records are retained; pending legacy challenges cannot be consumed
-- via the replaced functions. No automatic authorization, deployment or provisioning.
-- New gateway and dedicated PostgreSQL migration regressions remain mandatory.
