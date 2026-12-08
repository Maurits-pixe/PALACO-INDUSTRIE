-- v14.7 draft: serialize authority issue/consume with v13.6 custody append.
-- Requires v14.4 and v14.5. Local head continuity only.
BEGIN;
GRANT USAGE ON SCHEMA palaco_recovery_snapshot_custody TO palaco_snapauth_executor_v145;
GRANT SELECT(database_id,registry_id,revision,entry_digest) ON palaco_recovery_snapshot_custody.checkpoints TO palaco_snapauth_executor_v145;
CREATE FUNCTION palaco_snapshot_authority.lock_current_head(p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE current_revision bigint; current_digest text;
BEGIN
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'read committed required for current head' USING ERRCODE='25001';
 END IF;
 IF p_database IS NULL OR p_registry IS NULL OR p_revision IS NULL OR p_head IS NULL THEN RETURN false; END IF;
 -- Exact same scope and salt as the v13.6 append guard.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(p_database,p_registry)::text,13600));
 SELECT c.revision,c.entry_digest INTO current_revision,current_digest
 FROM palaco_recovery_snapshot_custody.checkpoints c
 WHERE c.database_id=p_database AND c.registry_id=p_registry ORDER BY c.revision DESC LIMIT 1;
 RETURN FOUND AND current_revision=p_revision AND current_digest=p_head;
END $$;
REVOKE ALL ON FUNCTION palaco_snapshot_authority.lock_current_head(text,text,bigint,text) FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.lock_current_head(text,text,bigint,text) TO palaco_snapauth_executor_v145;
CREATE OR REPLACE FUNCTION palaco_snapshot_authority.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
 IF NOT palaco_snapshot_authority.lock_current_head(p_database,p_registry,p_revision,p_head) THEN RETURN; END IF;
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_snapshot_authority.issued AS i
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE OR REPLACE FUNCTION palaco_snapshot_authority.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_snapshot_authority.issued%ROWTYPE; t timestamptz;
BEGIN
 SELECT * INTO i FROM palaco_snapshot_authority.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT palaco_snapshot_authority.lock_current_head(i.database_id,i.registry_id,i.revision,i.head_digest) THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report) IS DISTINCT FROM 'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR COALESCE(p_report->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid snapshot authority envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>4 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 -- Serialize competing consumers, then check time; a waiting request may expire.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,14400));
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_snapshot_authority.evidence AS e
 VALUES(p_challenge,p_digest,p_report,t)
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;

-- CREATE OR REPLACE preserves v14.5 ownership and ACLs; explicitly retain isolation.
REVOKE ALL ON FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) FROM PUBLIC,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145;
REVOKE ALL ON FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_reader_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) TO palaco_snapauth_issuer_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) TO palaco_snapauth_consumer_v145;
COMMIT;
-- The new narrow custody ACL must be recognized by a subsequent version of the
-- v14.1 strict privilege baseline and signed attestation protocol before runtime use.
-- External anchor freshness, signature validity and independent integration tests remain required.
