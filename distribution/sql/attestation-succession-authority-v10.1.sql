-- v10.1 draft: trusted writer entrypoint, no native signature verification.
BEGIN;
DO $$
DECLARE n text;
BEGIN
 FOREACH n IN ARRAY ARRAY['palaco_attestation_writer_v101','palaco_attestation_reader_v101','palaco_attestation_witness_v101','palaco_attestation_executor_v101'] LOOP
  IF NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n) THEN
   EXECUTE format('CREATE ROLE %I NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS',n);
  END IF;
  IF EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=n AND
   (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolbypassrls))
   OR EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member OR r.oid=m.roleid WHERE r.rolname=n)
  THEN RAISE EXCEPTION 'unsafe succession role'; END IF;
 END LOOP;
END $$;
REVOKE ALL ON SCHEMA palaco_attestation_succession FROM PUBLIC,palaco_attestation_writer_v101,palaco_attestation_reader_v101,palaco_attestation_witness_v101,palaco_attestation_executor_v101;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_attestation_succession FROM PUBLIC,palaco_attestation_writer_v101,palaco_attestation_reader_v101,palaco_attestation_witness_v101,palaco_attestation_executor_v101;
GRANT USAGE ON SCHEMA palaco_attestation_succession TO palaco_attestation_writer_v101,palaco_attestation_reader_v101;
GRANT SELECT ON palaco_attestation_succession.checkpoints TO palaco_attestation_reader_v101;
CREATE OR REPLACE FUNCTION palaco_attestation_succession.append_checkpoint(
 p_registry text,p_revision bigint,p_previous text,p_digest text,p_archive text,p_count integer,p_consumed integer,p_evidence jsonb)
RETURNS TABLE(revision bigint,entry_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RETURN QUERY INSERT INTO palaco_attestation_succession.checkpoints AS c
 (registry_id,revision,previous_digest,entry_digest,archive_digest,record_count,consumed_count,evidence)
 VALUES(p_registry,p_revision,p_previous,p_digest,p_archive,p_count,p_consumed,p_evidence)
 RETURNING c.revision,c.entry_digest;
END $$;
REVOKE ALL ON FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) FROM PUBLIC,palaco_attestation_reader_v101,palaco_attestation_witness_v101;
GRANT EXECUTE ON FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) TO palaco_attestation_writer_v101;
GRANT USAGE,CREATE ON SCHEMA palaco_attestation_succession TO palaco_attestation_executor_v101;
GRANT SELECT,INSERT ON palaco_attestation_succession.checkpoints TO palaco_attestation_executor_v101;
ALTER FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) OWNER TO palaco_attestation_executor_v101;
REVOKE CREATE ON SCHEMA palaco_attestation_succession FROM palaco_attestation_executor_v101;
COMMIT;
-- Provision separate login principals; audit legacy grants and function ownership before deployment.
