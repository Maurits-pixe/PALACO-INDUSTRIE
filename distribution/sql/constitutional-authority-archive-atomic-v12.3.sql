-- v12.3 draft: transaction-scoped lock shared with authority issue/consume and constitutional succession.
BEGIN;
GRANT USAGE ON SCHEMA palaco_constitutional_authority TO palaco_archive_executor_v119;
GRANT SELECT ON palaco_constitutional_authority.issued,palaco_constitutional_authority.evidence TO palaco_archive_executor_v119;
GRANT USAGE ON SCHEMA palaco_attestation_succession TO palaco_archive_executor_v119;
GRANT SELECT(registry_id,revision,entry_digest) ON palaco_attestation_succession.checkpoints TO palaco_archive_executor_v119;
CREATE FUNCTION palaco_constauth_archive.lock_snapshot(p_registry text,p_revision bigint,p_head text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER VOLATILE SET search_path=pg_catalog,pg_temp AS $$
DECLARE r bigint; d text;
BEGIN
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'read committed required' USING ERRCODE='25001';
 END IF;
 IF p_registry IS NULL OR p_revision IS NULL OR p_head IS NULL THEN RETURN false; END IF;
 -- Same lock as v10.0 succession and v11.0 authority issue/consume.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_registry,10000));
 SELECT revision,entry_digest INTO r,d FROM palaco_attestation_succession.checkpoints
 WHERE registry_id=p_registry ORDER BY revision DESC LIMIT 1;
 RETURN FOUND AND r=p_revision AND d=p_head;
END $$;
GRANT CREATE ON SCHEMA palaco_constauth_archive TO palaco_archive_executor_v119;
ALTER FUNCTION palaco_constauth_archive.lock_snapshot(text,bigint,text) OWNER TO palaco_archive_executor_v119;
REVOKE CREATE ON SCHEMA palaco_constauth_archive FROM palaco_archive_executor_v119;
REVOKE ALL ON FUNCTION palaco_constauth_archive.lock_snapshot(text,bigint,text) FROM PUBLIC,palaco_archive_reader_v119,palaco_archive_witness_v119;
GRANT EXECUTE ON FUNCTION palaco_constauth_archive.lock_snapshot(text,bigint,text) TO palaco_archive_writer_v119;
-- Lock and check head before append even for legacy callers. Snapshot verification
-- must still occur inside the same transaction through the v12.3 adapter.
CREATE OR REPLACE FUNCTION palaco_constauth_archive.append_checkpoint(
 p_database text,p_registry text,p_revision bigint,p_previous text,p_digest text,p_archive text,
 p_checkpoint_revision bigint,p_checkpoint_head text,p_count integer,p_consumed integer,p_evidence jsonb)
RETURNS TABLE(revision bigint,entry_digest text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF NOT palaco_constauth_archive.lock_snapshot(p_registry,p_checkpoint_revision,p_checkpoint_head) THEN
  RAISE EXCEPTION 'constitutional checkpoint changed' USING ERRCODE='23514';
 END IF;
 RETURN QUERY INSERT INTO palaco_constauth_archive.checkpoints AS c
 (database_id,registry_id,revision,previous_digest,entry_digest,archive_digest,checkpoint_revision,checkpoint_head,record_count,consumed_count,evidence)
 VALUES(p_database,p_registry,p_revision,p_previous,p_digest,p_archive,p_checkpoint_revision,p_checkpoint_head,p_count,p_consumed,p_evidence)
 RETURNING c.revision,c.entry_digest;
END $$;
-- Writer uses one dedicated transaction connection; restricted read access is necessary
-- for application verification while the lock is held. Do not grant direct table writes.
GRANT USAGE ON SCHEMA palaco_constitutional_authority,palaco_attestation_succession TO palaco_archive_writer_v119;
GRANT SELECT ON palaco_constitutional_authority.issued,palaco_constitutional_authority.evidence,palaco_attestation_succession.checkpoints TO palaco_archive_writer_v119;
COMMIT;
