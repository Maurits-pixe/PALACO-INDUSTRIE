-- v15.0 draft: one-way protocol cutover, preserving historical evidence.
-- Requires v14.7; coordinated downtime and independent migration approval required.
BEGIN;
LOCK TABLE palaco_snapshot_authority.issued,palaco_snapshot_authority.evidence IN ACCESS EXCLUSIVE MODE;
ALTER TABLE palaco_snapshot_authority.issued ADD COLUMN protocol text NOT NULL DEFAULT '14.2' CHECK(protocol IN ('14.2','14.9'));
ALTER TABLE palaco_snapshot_authority.evidence ADD COLUMN protocol text NOT NULL DEFAULT '14.2' CHECK(protocol IN ('14.2','14.9'));
ALTER TABLE palaco_snapshot_authority.issued ADD CONSTRAINT snapshot_protocol_identity_v150 UNIQUE(challenge,protocol);
ALTER TABLE palaco_snapshot_authority.evidence ADD CONSTRAINT snapshot_protocol_binding_v150 FOREIGN KEY(challenge,protocol) REFERENCES palaco_snapshot_authority.issued(challenge,protocol);
ALTER TABLE palaco_snapshot_authority.evidence ADD CONSTRAINT snapshot_report_protocol_v150 CHECK(protocol='14.2' OR (report->>'protocol') IS NOT DISTINCT FROM '14.9');
ALTER TABLE palaco_snapshot_authority.issued ALTER COLUMN protocol DROP DEFAULT;
ALTER TABLE palaco_snapshot_authority.evidence ALTER COLUMN protocol DROP DEFAULT;
CREATE OR REPLACE FUNCTION palaco_snapshot_authority.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
 IF NOT palaco_snapshot_authority.lock_current_head(p_database,p_registry,p_revision,p_head) THEN RETURN; END IF;
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_snapshot_authority.issued AS i
 (challenge,database_id,registry_id,revision,head_digest,issued_at,expires_at,protocol)
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes','14.9')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE OR REPLACE FUNCTION palaco_snapshot_authority.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_snapshot_authority.issued%ROWTYPE; t timestamptz;
BEGIN
 SELECT * INTO i FROM palaco_snapshot_authority.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
 IF i.protocol IS DISTINCT FROM '14.9' THEN RETURN; END IF;
 IF NOT palaco_snapshot_authority.lock_current_head(i.database_id,i.registry_id,i.revision,i.head_digest) THEN RETURN; END IF;
 IF p_report IS NULL OR jsonb_typeof(p_report) IS DISTINCT FROM 'object' OR octet_length(p_report::text)>131072
 OR (p_report->>'protocol') IS DISTINCT FROM '14.9'
 OR (p_report->>'challenge') IS DISTINCT FROM i.challenge
 OR (p_report->>'databaseId') IS DISTINCT FROM i.database_id
 OR (p_report->>'registryId') IS DISTINCT FROM i.registry_id
 OR (p_report->>'revision') IS DISTINCT FROM i.revision::text
 OR (p_report->>'headDigest') IS DISTINCT FROM i.head_digest
 OR COALESCE(p_report->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR jsonb_typeof(p_report->'rows') IS DISTINCT FROM 'array'
 OR COALESCE(p_report->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid snapshot authority envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_report->'rows')<>5 THEN RAISE EXCEPTION 'invalid role count' USING ERRCODE='22023'; END IF;
 -- Serialize competing consumers, then check time; a waiting request may expire.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,14400));
 t:=clock_timestamp();
 IF t<i.issued_at OR t>=i.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_snapshot_authority.evidence AS e
 (challenge,report_digest,report,recorded_at,protocol)
 VALUES(p_challenge,p_digest,p_report,t,'14.9')
 ON CONFLICT ON CONSTRAINT evidence_pkey DO NOTHING RETURNING e.challenge,e.report_digest;
END $$;


-- Existing functions keep their restricted ownership. Reject legacy envelopes.
REVOKE ALL ON FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) FROM PUBLIC,palaco_snapauth_consumer_v145,palaco_snapauth_reader_v145;
REVOKE ALL ON FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) FROM PUBLIC,palaco_snapauth_issuer_v145,palaco_snapauth_reader_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.issue(text,text,text,bigint,text) TO palaco_snapauth_issuer_v145;
GRANT EXECUTE ON FUNCTION palaco_snapshot_authority.consume(text,text,jsonb) TO palaco_snapauth_consumer_v145;
COMMIT;
-- Legacy records retain protocol 14.2. No legacy pending challenge can be consumed
-- through the new function. This is not protection against a privileged database
-- restore or malicious executor. New application gateway and migration tests required.
