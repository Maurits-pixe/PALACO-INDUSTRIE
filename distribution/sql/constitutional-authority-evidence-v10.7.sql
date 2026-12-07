-- v10.7 draft: immutable checkpoint-bound authority challenges and atomic evidence.
-- Trusted application must independently verify checkpoint and Ed25519 report.
BEGIN;
ALTER TABLE palaco_attestation_succession.checkpoints
 ADD CONSTRAINT authority_checkpoint_identity_v107 UNIQUE(registry_id,revision,entry_digest);
CREATE SCHEMA palaco_constitutional_authority;
CREATE TABLE palaco_constitutional_authority.issued(
 challenge text PRIMARY KEY CHECK(challenge ~ '^[a-f0-9]{64}$'),
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 registry_id text NOT NULL,
 revision bigint NOT NULL,
 head_digest text NOT NULL,
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL,
 CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes'),
 FOREIGN KEY(registry_id,revision,head_digest)
 REFERENCES palaco_attestation_succession.checkpoints(registry_id,revision,entry_digest)
);
CREATE TABLE palaco_constitutional_authority.evidence(
 challenge text PRIMARY KEY REFERENCES palaco_constitutional_authority.issued(challenge),
 report_digest text NOT NULL CHECK(report_digest ~ '^[a-f0-9]{64}$'),
 report jsonb NOT NULL CHECK(jsonb_typeof(report)='object' AND octet_length(report::text)<=131072),
 recorded_at timestamptz NOT NULL,
 CHECK((report->>'challenge') IS NOT DISTINCT FROM challenge)
);
CREATE FUNCTION palaco_constitutional_authority.immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN RAISE EXCEPTION 'immutable constitutional authority register' USING ERRCODE='23514'; END $$;
CREATE TRIGGER immutable_issued BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_constitutional_authority.issued
 FOR EACH STATEMENT EXECUTE FUNCTION palaco_constitutional_authority.immutable();
CREATE TRIGGER immutable_evidence BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_constitutional_authority.evidence
 FOR EACH STATEMENT EXECUTE FUNCTION palaco_constitutional_authority.immutable();
CREATE FUNCTION palaco_constitutional_authority.issue(p_challenge text,p_database text,p_registry text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz:=clock_timestamp();
BEGIN
 RETURN QUERY INSERT INTO palaco_constitutional_authority.issued AS i
 VALUES(p_challenge,p_database,p_registry,p_revision,p_head,t,t+interval '10 minutes')
 ON CONFLICT ON CONSTRAINT issued_pkey DO NOTHING RETURNING i.challenge;
END $$;
CREATE FUNCTION palaco_constitutional_authority.consume(p_challenge text,p_digest text,p_report jsonb)
RETURNS TABLE(challenge text,report_digest text) LANGUAGE plpgsql SECURITY INVOKER SET search_path=pg_catalog,pg_temp AS $$
DECLARE i palaco_constitutional_authority.issued%ROWTYPE; t timestamptz;
BEGIN
 SELECT * INTO i FROM palaco_constitutional_authority.issued AS s WHERE s.challenge=p_challenge;
 IF NOT FOUND THEN RETURN; END IF;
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
REVOKE ALL ON SCHEMA palaco_constitutional_authority FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_constitutional_authority FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_constitutional_authority FROM PUBLIC;
COMMIT;
-- One-time migration. Separate least-privilege roles and independently verified current head required before runtime use.
