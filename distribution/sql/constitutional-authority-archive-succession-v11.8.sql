-- v11.8 draft: durable dual-witness authority archive succession.
-- Requires v10.7 composite checkpoint identity. Application verifies v11.5 signatures.
BEGIN;
CREATE SCHEMA palaco_constauth_archive;
CREATE TABLE palaco_constauth_archive.checkpoints(
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 registry_id text NOT NULL CHECK(registry_id ~ '^[a-z][a-z0-9._-]{2,79}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 previous_digest text NOT NULL CHECK(previous_digest ~ '^[a-f0-9]{64}$'),
 entry_digest text NOT NULL CHECK(entry_digest ~ '^[a-f0-9]{64}$'),
 archive_digest text NOT NULL CHECK(archive_digest ~ '^[a-f0-9]{64}$'),
 checkpoint_revision bigint NOT NULL CHECK(checkpoint_revision BETWEEN 1 AND 10000),
 checkpoint_head text NOT NULL CHECK(checkpoint_head ~ '^[a-f0-9]{64}$'),
 record_count integer NOT NULL CHECK(record_count BETWEEN 0 AND 10000),
 consumed_count integer NOT NULL CHECK(consumed_count BETWEEN 0 AND record_count),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=16384),
 PRIMARY KEY(database_id,registry_id,revision),
 UNIQUE(database_id,registry_id,entry_digest),
 FOREIGN KEY(registry_id,checkpoint_revision,checkpoint_head)
 REFERENCES palaco_attestation_succession.checkpoints(registry_id,revision,entry_digest)
);
CREATE FUNCTION palaco_constauth_archive.guard()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'immutable archive succession' USING ERRCODE='23514'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(NEW.database_id,NEW.registry_id)::text,11800));
 SELECT revision,entry_digest,record_count,consumed_count,checkpoint_revision,checkpoint_head INTO prior
 FROM palaco_constauth_archive.checkpoints WHERE database_id=NEW.database_id AND registry_id=NEW.registry_id
 ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND THEN
  IF NEW.revision<>1 OR NEW.previous_digest<>repeat('0',64) THEN RAISE EXCEPTION 'invalid archive genesis' USING ERRCODE='23514'; END IF;
 ELSIF NEW.revision<>prior.revision+1 OR NEW.previous_digest<>prior.entry_digest
  OR NEW.record_count<prior.record_count OR NEW.consumed_count<prior.consumed_count
  OR NEW.checkpoint_revision<prior.checkpoint_revision
  OR (NEW.checkpoint_revision=prior.checkpoint_revision AND NEW.checkpoint_head<>prior.checkpoint_head)
 THEN RAISE EXCEPTION 'archive succession conflict' USING ERRCODE='23514'; END IF;
 IF (NEW.evidence->>'databaseId') IS DISTINCT FROM NEW.database_id
 OR (NEW.evidence->>'registryId') IS DISTINCT FROM NEW.registry_id
 OR (NEW.evidence->>'revision') IS DISTINCT FROM NEW.revision::text
 OR (NEW.evidence->>'previousDigest') IS DISTINCT FROM NEW.previous_digest
 OR (NEW.evidence->>'archiveDigest') IS DISTINCT FROM NEW.archive_digest
 OR (NEW.evidence->>'checkpointRevision') IS DISTINCT FROM NEW.checkpoint_revision::text
 OR (NEW.evidence->>'checkpointHead') IS DISTINCT FROM NEW.checkpoint_head
 OR (NEW.evidence->>'count') IS DISTINCT FROM NEW.record_count::text
 OR (NEW.evidence->>'consumed') IS DISTINCT FROM NEW.consumed_count::text
 OR jsonb_typeof(NEW.evidence->'witnesses') IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'archive evidence mismatch' USING ERRCODE='23514'; END IF;
 IF jsonb_array_length(NEW.evidence->'witnesses')<>2 THEN RAISE EXCEPTION 'two witnesses required' USING ERRCODE='23514'; END IF;
 IF COALESCE(NEW.evidence->'witnesses'->0->>'identityId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(NEW.evidence->'witnesses'->1->>'identityId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR (NEW.evidence->'witnesses'->0->>'identityId') COLLATE "C">=(NEW.evidence->'witnesses'->1->>'identityId') COLLATE "C"
 OR COALESCE(NEW.evidence->'witnesses'->0->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(NEW.evidence->'witnesses'->1->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
 OR COALESCE(NEW.evidence->'witnesses'->0->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 OR COALESCE(NEW.evidence->'witnesses'->1->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
 THEN RAISE EXCEPTION 'invalid witness envelope' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER succession_insert BEFORE INSERT ON palaco_constauth_archive.checkpoints FOR EACH ROW EXECUTE FUNCTION palaco_constauth_archive.guard();
CREATE TRIGGER succession_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_constauth_archive.checkpoints FOR EACH STATEMENT EXECUTE FUNCTION palaco_constauth_archive.guard();
REVOKE ALL ON SCHEMA palaco_constauth_archive FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_constauth_archive FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_constauth_archive FROM PUBLIC;
COMMIT;
-- One-time migration; no runtime grants. SQL verifies structure, not Ed25519 or snapshot contents.
