-- v11.9 draft: restricted archive succession append entrypoint.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_archive_writer_v119','palaco_archive_reader_v119','palaco_archive_witness_v119','palaco_archive_executor_v119'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',n);
  END IF;
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe archive succession role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_constauth_archive FROM PUBLIC,palaco_archive_writer_v119,palaco_archive_reader_v119,palaco_archive_witness_v119,palaco_archive_executor_v119;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_constauth_archive FROM PUBLIC,palaco_archive_writer_v119,palaco_archive_reader_v119,palaco_archive_witness_v119,palaco_archive_executor_v119;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_constauth_archive FROM PUBLIC,palaco_archive_writer_v119,palaco_archive_reader_v119,palaco_archive_witness_v119,palaco_archive_executor_v119;
GRANT USAGE ON SCHEMA palaco_constauth_archive TO palaco_archive_writer_v119,palaco_archive_reader_v119,palaco_archive_executor_v119;
GRANT SELECT ON palaco_constauth_archive.checkpoints TO palaco_archive_reader_v119,palaco_archive_executor_v119;
GRANT INSERT ON palaco_constauth_archive.checkpoints TO palaco_archive_executor_v119;
CREATE FUNCTION palaco_constauth_archive.append_checkpoint(
 p_database text,p_registry text,p_revision bigint,p_previous text,p_digest text,p_archive text,
 p_checkpoint_revision bigint,p_checkpoint_head text,p_count integer,p_consumed integer,p_evidence jsonb)
RETURNS TABLE(revision bigint,entry_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY INSERT INTO palaco_constauth_archive.checkpoints AS c
 (database_id,registry_id,revision,previous_digest,entry_digest,archive_digest,checkpoint_revision,checkpoint_head,record_count,consumed_count,evidence)
 VALUES(p_database,p_registry,p_revision,p_previous,p_digest,p_archive,p_checkpoint_revision,p_checkpoint_head,p_count,p_consumed,p_evidence)
 RETURNING c.revision,c.entry_digest;
END $$;
GRANT CREATE ON SCHEMA palaco_constauth_archive TO palaco_archive_executor_v119;
ALTER FUNCTION palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb) OWNER TO palaco_archive_executor_v119;
REVOKE CREATE ON SCHEMA palaco_constauth_archive FROM palaco_archive_executor_v119;
REVOKE ALL ON FUNCTION palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb) FROM PUBLIC,palaco_archive_reader_v119,palaco_archive_witness_v119,palaco_archive_writer_v119;
GRANT EXECUTE ON FUNCTION palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb) TO palaco_archive_writer_v119;
COMMIT;
-- Provision login principals separately. Trusted writer must verify full signed history.
