-- v13.7 draft: isolate historical snapshot custody principals.
-- Requires v13.6. Cryptographic and external custody checks are application duties.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_snapshot_writer_v137','palaco_snapshot_reader_v137','palaco_snapshot_witness_v137','palaco_snapshot_executor_v137'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'snapshot role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
 END LOOP;
END $$;
CREATE FUNCTION palaco_recovery_snapshot_custody.append_checkpoint(
 p_database text,p_registry text,p_revision bigint,p_previous text,p_entry text,p_snapshot text,
 p_count integer,p_intents integer,p_challenges integer,p_consumed integer,p_evidence jsonb,p_rows jsonb)
RETURNS TABLE(revision bigint,entry_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
DECLARE a jsonb; b jsonb;
BEGIN
 IF p_evidence IS NULL OR jsonb_typeof(p_evidence) IS DISTINCT FROM 'object'
 OR octet_length(p_evidence::text)>16384
 OR p_rows IS NULL OR jsonb_typeof(p_rows) IS DISTINCT FROM 'array'
 OR octet_length(p_rows::text)>67108864
 OR jsonb_typeof(p_evidence->'witnesses') IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'invalid snapshot envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_evidence->'witnesses')<>2 THEN
  RAISE EXCEPTION 'two witnesses required' USING ERRCODE='22023'; END IF;
 a:=p_evidence->'witnesses'->0;b:=p_evidence->'witnesses'->1;
 IF jsonb_typeof(a) IS DISTINCT FROM 'object' OR jsonb_typeof(b) IS DISTINCT FROM 'object'
 OR COALESCE(a->>'identityId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(b->>'identityId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR (a->>'identityId') COLLATE "C">=(b->>'identityId') COLLATE "C"
 OR COALESCE(a->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(b->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(a->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 OR COALESCE(b->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid witness envelope' USING ERRCODE='22023'; END IF;
 RETURN QUERY INSERT INTO palaco_recovery_snapshot_custody.checkpoints AS c
 (database_id,registry_id,revision,previous_digest,entry_digest,snapshot_digest,record_count,intent_count,challenge_count,consumed_count,evidence,snapshot_rows)
 VALUES(p_database,p_registry,p_revision,p_previous,p_entry,p_snapshot,p_count,p_intents,p_challenges,p_consumed,p_evidence,p_rows)
 RETURNING c.revision,c.entry_digest;
END $$;
REVOKE ALL ON SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC,palaco_snapshot_writer_v137,palaco_snapshot_reader_v137,palaco_snapshot_witness_v137,palaco_snapshot_executor_v137;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC,palaco_snapshot_writer_v137,palaco_snapshot_reader_v137,palaco_snapshot_witness_v137,palaco_snapshot_executor_v137;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC,palaco_snapshot_writer_v137,palaco_snapshot_reader_v137,palaco_snapshot_witness_v137,palaco_snapshot_executor_v137;
GRANT USAGE ON SCHEMA palaco_recovery_snapshot_custody TO palaco_snapshot_writer_v137,palaco_snapshot_reader_v137,palaco_snapshot_executor_v137;
GRANT SELECT ON palaco_recovery_snapshot_custody.checkpoints TO palaco_snapshot_reader_v137,palaco_snapshot_executor_v137;
GRANT INSERT ON palaco_recovery_snapshot_custody.checkpoints TO palaco_snapshot_executor_v137;
GRANT CREATE ON SCHEMA palaco_recovery_snapshot_custody TO palaco_snapshot_executor_v137;
ALTER FUNCTION palaco_recovery_snapshot_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,jsonb,jsonb) OWNER TO palaco_snapshot_executor_v137;
REVOKE CREATE ON SCHEMA palaco_recovery_snapshot_custody FROM palaco_snapshot_executor_v137;
GRANT EXECUTE ON FUNCTION palaco_recovery_snapshot_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,jsonb,jsonb) TO palaco_snapshot_writer_v137;
COMMIT;
-- Separate login provisioning and effective membership/ACL review required.
-- Witness role has no database access. The executor can write only as a trusted owner.
-- This boundary checks witness structure, not actual Ed25519 signatures or digest validity.
