-- v11.0 draft: serialize authority issue/consume with the v10.0 checkpoint writer.
-- Apply after v10.7 and v10.8 as trusted provisioning administrator.
BEGIN;
GRANT USAGE ON SCHEMA palaco_attestation_succession TO palaco_constauth_executor_v108;
GRANT SELECT(registry_id,revision,entry_digest) ON palaco_attestation_succession.checkpoints TO palaco_constauth_executor_v108;
CREATE FUNCTION palaco_constitutional_authority.lock_current_head(p_registry text,p_revision bigint,p_head text)
RETURNS boolean LANGUAGE plpgsql SECURITY INVOKER VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE current_revision bigint; current_digest text;
BEGIN
 -- A transaction-level snapshot predating lock acquisition is unsafe.
 IF current_setting('transaction_isolation') <> 'read committed' THEN
  RAISE EXCEPTION 'read committed required for current head' USING ERRCODE='25001';
 END IF;
 IF p_registry IS NULL OR p_revision IS NULL OR p_head IS NULL THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_registry,10000));
 SELECT c.revision,c.entry_digest INTO current_revision,current_digest
 FROM palaco_attestation_succession.checkpoints c
 WHERE c.registry_id=p_registry ORDER BY c.revision DESC LIMIT 1;
 RETURN FOUND AND current_revision=p_revision AND current_digest=p_head;
END $$;
REVOKE ALL ON FUNCTION palaco_constitutional_authority.lock_current_head(text,bigint,text) FROM PUBLIC,palaco_constauth_issuer_v108,palaco_constauth_consumer_v108,palaco_constauth_reader_v108;
GRANT EXECUTE ON FUNCTION palaco_constitutional_authority.lock_current_head(text,bigint,text) TO palaco_constauth_executor_v108;
CREATE OR REPLACE FUNCTION palaco_constitutional_authority.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
 IF NOT palaco_constitutional_authority.lock_current_head(p_registry,p_revision,p_head) THEN RETURN; END IF;
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_constitutional_authority.issued AS i
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE OR REPLACE FUNCTION palaco_constitutional_authority.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_constitutional_authority.issued%ROWTYPE; t timestamptz;
BEGIN
 SELECT * INTO i FROM palaco_constitutional_authority.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF NOT palaco_constitutional_authority.lock_current_head(i.registry_id,i.revision,i.head_digest) THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report)<>'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid constitutional authority envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>4 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_constitutional_authority.evidence AS e
 VALUES(p_challenge,p_digest,p_report,t)
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;

-- Preserve restricted ownership and explicitly reset public/function grants.
ALTER FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) OWNER TO palaco_constauth_executor_v108;
ALTER FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) OWNER TO palaco_constauth_executor_v108;
REVOKE ALL ON FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) FROM PUBLIC,palaco_constauth_consumer_v108,palaco_constauth_reader_v108;
REVOKE ALL ON FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) FROM PUBLIC,palaco_constauth_issuer_v108,palaco_constauth_reader_v108;
GRANT EXECUTE ON FUNCTION palaco_constitutional_authority.issue(text,text,text,bigint,text) TO palaco_constauth_issuer_v108;
GRANT EXECUTE ON FUNCTION palaco_constitutional_authority.consume(text,text,jsonb) TO palaco_constauth_consumer_v108;
COMMIT;
-- Local head continuity only: external anchor freshness and signature validity remain application trust obligations.
