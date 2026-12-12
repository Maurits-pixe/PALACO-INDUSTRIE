-- v15.9 draft: isolate constitutional authority archive custody principals.
-- Requires v15.8. Cryptographic and external custody checks are application duties.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_autharchive_writer_v159','palaco_autharchive_reader_v159','palaco_autharchive_witness_v159','palaco_autharchive_executor_v159'] LOOP
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   RAISE EXCEPTION 'authority archive role already exists; inspect provisioning: %',n;
  END IF;
  EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',n);
 END LOOP;
END $$;
CREATE FUNCTION palaco_authority_archive_custody.append_checkpoint(
 p_database text,p_registry text,p_revision bigint,p_previous text,p_entry text,p_snapshot text,
 p_count integer,p_pending integer,p_consumed integer,p_legacy integer,p_current integer,p_evidence jsonb,p_rows jsonb)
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
 RETURN QUERY INSERT INTO palaco_authority_archive_custody.checkpoints AS c
 (database_id,registry_id,revision,previous_digest,entry_digest,snapshot_digest,record_count,pending_count,consumed_count,legacy_count,current_count,evidence,snapshot_rows)
 VALUES(p_database,p_registry,p_revision,p_previous,p_entry,p_snapshot,p_count,p_pending,p_consumed,p_legacy,p_current,p_evidence,p_rows)
 RETURNING c.revision,c.entry_digest;
END $$;
REVOKE ALL ON SCHEMA palaco_authority_archive_custody FROM PUBLIC,palaco_autharchive_writer_v159,palaco_autharchive_reader_v159,palaco_autharchive_witness_v159,palaco_autharchive_executor_v159;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_authority_archive_custody FROM PUBLIC,palaco_autharchive_writer_v159,palaco_autharchive_reader_v159,palaco_autharchive_witness_v159,palaco_autharchive_executor_v159;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_authority_archive_custody FROM PUBLIC,palaco_autharchive_writer_v159,palaco_autharchive_reader_v159,palaco_autharchive_witness_v159,palaco_autharchive_executor_v159;
GRANT USAGE ON SCHEMA palaco_authority_archive_custody TO palaco_autharchive_writer_v159,palaco_autharchive_reader_v159,palaco_autharchive_executor_v159;
GRANT SELECT ON palaco_authority_archive_custody.checkpoints TO palaco_autharchive_reader_v159,palaco_autharchive_executor_v159;
GRANT INSERT ON palaco_authority_archive_custody.checkpoints TO palaco_autharchive_executor_v159;
GRANT CREATE ON SCHEMA palaco_authority_archive_custody TO palaco_autharchive_executor_v159;
ALTER FUNCTION palaco_authority_archive_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb) OWNER TO palaco_autharchive_executor_v159;
REVOKE CREATE ON SCHEMA palaco_authority_archive_custody FROM palaco_autharchive_executor_v159;
GRANT EXECUTE ON FUNCTION palaco_authority_archive_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb) TO palaco_autharchive_writer_v159;
COMMIT;
-- Separate login provisioning and effective membership/ACL review required.
-- Witness role has no database access. The executor can write only as a trusted owner.
-- This boundary checks witness structure, not actual Ed25519 signatures or digest validity.
