-- v17.2 draft: one-way protocol cutover. Requires v16.6/v16.7/v16.9.
-- Quiesce all callers before migration; preserve historical evidence and ACLs.
BEGIN;
LOCK TABLE palaco_autharchive_attestation.issued,palaco_autharchive_attestation.evidence IN ACCESS EXCLUSIVE MODE;
ALTER TABLE palaco_autharchive_attestation.issued ADD COLUMN protocol text NOT NULL DEFAULT '16.4' CHECK(protocol IN ('16.4','17.1'));
ALTER TABLE palaco_autharchive_attestation.evidence ADD COLUMN protocol text NOT NULL DEFAULT '16.4' CHECK(protocol IN ('16.4','17.1'));
-- Replace the original report-protocol check by identifying its exact expression.
DO $$
DECLARE c text; n integer;
BEGIN
 SELECT count(*),min(conname) INTO n,c FROM pg_catalog.pg_constraint
 WHERE conrelid='palaco_autharchive_attestation.evidence'::regclass AND contype='c'
 AND pg_catalog.pg_get_expr(conbin,conrelid) = '((report ->> ''protocol''::text) IS NOT DISTINCT FROM ''16.4''::text)';
 IF n<>1 THEN RAISE EXCEPTION 'expected exactly one legacy report protocol constraint'; END IF;
 EXECUTE format('ALTER TABLE palaco_autharchive_attestation.evidence DROP CONSTRAINT %I',c);
END $$;
ALTER TABLE palaco_autharchive_attestation.issued ADD CONSTRAINT archive_attestation_protocol_identity_v172 UNIQUE(challenge,protocol);
ALTER TABLE palaco_autharchive_attestation.evidence ADD CONSTRAINT archive_attestation_protocol_binding_v172 FOREIGN KEY(challenge,protocol) REFERENCES palaco_autharchive_attestation.issued(challenge,protocol);
ALTER TABLE palaco_autharchive_attestation.evidence ADD CONSTRAINT archive_attestation_report_protocol_v172 CHECK((report->>'protocol') IS NOT DISTINCT FROM protocol);
ALTER TABLE palaco_autharchive_attestation.issued ALTER COLUMN protocol DROP DEFAULT;
ALTER TABLE palaco_autharchive_attestation.evidence ALTER COLUMN protocol DROP DEFAULT;
CREATE OR REPLACE FUNCTION palaco_autharchive_attestation.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz; latest_revision bigint; latest_digest text;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' THEN RAISE EXCEPTION 'invalid challenge' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,16600));
 IF p_database IS NULL OR p_registry IS NULL OR p_revision IS NULL OR p_head IS NULL THEN
  RAISE EXCEPTION 'missing checkpoint identity' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_database,p_registry)::text,15800));
 SELECT c.revision,c.entry_digest INTO latest_revision,latest_digest
 FROM palaco_authority_archive_custody.checkpoints c
 WHERE c.database_id=p_database AND c.registry_id=p_registry ORDER BY c.revision DESC LIMIT 1;
 IF NOT FOUND OR latest_revision IS DISTINCT FROM p_revision OR latest_digest IS DISTINCT FROM p_head THEN RETURN; END IF;
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_autharchive_attestation.issued AS i
 (challenge,database_id,registry_id,revision,head_digest,issued_at,expires_at,protocol)
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes','17.1')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE OR REPLACE FUNCTION palaco_autharchive_attestation.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_autharchive_attestation.issued%ROWTYPE; t timestamptz; latest_revision bigint; latest_digest text;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF p_challenge IS NULL OR p_challenge !~ '^[a-f0-9]{64}$' OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
 THEN RAISE EXCEPTION 'invalid challenge or digest' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,16600));
 SELECT * INTO i FROM palaco_autharchive_attestation.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF i.protocol IS DISTINCT FROM '17.1' THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report) IS DISTINCT FROM 'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'protocol') IS DISTINCT FROM '17.1'
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR COALESCE(p_report->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid archive custody attestation envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>5 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(i.database_id,i.registry_id)::text,15800));
 SELECT c.revision,c.entry_digest INTO latest_revision,latest_digest
 FROM palaco_authority_archive_custody.checkpoints c
 WHERE c.database_id=i.database_id AND c.registry_id=i.registry_id ORDER BY c.revision DESC LIMIT 1;
 IF NOT FOUND OR latest_revision IS DISTINCT FROM i.revision OR latest_digest IS DISTINCT FROM i.head_digest THEN RETURN; END IF;
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_autharchive_attestation.evidence AS e
 (challenge,report_digest,report,recorded_at,protocol)
 VALUES(p_challenge,p_digest,p_report,t,'17.1')
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;
REVOKE ALL ON FUNCTION palaco_autharchive_attestation.issue(text,text,text,bigint,text) FROM PUBLIC,palaco_archatt_consumer_v167,palaco_archatt_reader_v167;
REVOKE ALL ON FUNCTION palaco_autharchive_attestation.consume(text,text,jsonb) FROM PUBLIC,palaco_archatt_issuer_v167,palaco_archatt_reader_v167;
GRANT EXECUTE ON FUNCTION palaco_autharchive_attestation.issue(text,text,text,bigint,text) TO palaco_archatt_issuer_v167;
GRANT EXECUTE ON FUNCTION palaco_autharchive_attestation.consume(text,text,jsonb) TO palaco_archatt_consumer_v167;
COMMIT;
-- Historical v16.4 records are retained; pending legacy challenges cannot be consumed
-- via the replaced functions. No automatic authorization, deployment or provisioning.
-- New gateway and dedicated PostgreSQL migration regressions remain mandatory.
