-- v10.0 draft. Separate attestation succession registry; trusted application verifies v9.7 signatures.
BEGIN;
CREATE SCHEMA IF NOT EXISTS palaco_attestation_succession;
CREATE TABLE IF NOT EXISTS palaco_attestation_succession.checkpoints(
 registry_id text NOT NULL CHECK(registry_id ~ '^[a-z][a-z0-9._-]{2,79}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 previous_digest text NOT NULL CHECK(previous_digest ~ '^[a-f0-9]{64}$'),
 entry_digest text NOT NULL CHECK(entry_digest ~ '^[a-f0-9]{64}$'),
 archive_digest text NOT NULL CHECK(archive_digest ~ '^[a-f0-9]{64}$'),
 record_count integer NOT NULL CHECK(record_count BETWEEN 0 AND 10000),
 consumed_count integer NOT NULL CHECK(consumed_count BETWEEN 0 AND record_count),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=16384),
 PRIMARY KEY(registry_id,revision), UNIQUE(registry_id,entry_digest)
);
CREATE OR REPLACE FUNCTION palaco_attestation_succession.guard()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'immutable succession' USING ERRCODE='23514'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(NEW.registry_id,10000));
 SELECT revision,entry_digest,record_count,consumed_count INTO prior
 FROM palaco_attestation_succession.checkpoints WHERE registry_id=NEW.registry_id ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND THEN
  IF NEW.revision<>1 OR NEW.previous_digest<>repeat('0',64) THEN RAISE EXCEPTION 'invalid genesis' USING ERRCODE='23514'; END IF;
 ELSIF NEW.revision<>prior.revision+1 OR NEW.previous_digest<>prior.entry_digest
  OR NEW.record_count<prior.record_count OR NEW.consumed_count<prior.consumed_count THEN
  RAISE EXCEPTION 'succession conflict' USING ERRCODE='23514';
 END IF;
 IF (NEW.evidence->>'registryId') IS DISTINCT FROM NEW.registry_id
 OR (NEW.evidence->>'revision') IS DISTINCT FROM NEW.revision::text
 OR (NEW.evidence->>'previousDigest') IS DISTINCT FROM NEW.previous_digest
 OR (NEW.evidence->>'archiveDigest') IS DISTINCT FROM NEW.archive_digest
 OR (NEW.evidence->>'count') IS DISTINCT FROM NEW.record_count::text
 OR (NEW.evidence->>'consumed') IS DISTINCT FROM NEW.consumed_count::text
 OR jsonb_typeof(NEW.evidence->'witnesses') IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'evidence mismatch' USING ERRCODE='23514'; END IF;
 IF jsonb_array_length(NEW.evidence->'witnesses')<>2 THEN RAISE EXCEPTION 'two witnesses required' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
DROP TRIGGER IF EXISTS succession_insert ON palaco_attestation_succession.checkpoints;
CREATE TRIGGER succession_insert BEFORE INSERT ON palaco_attestation_succession.checkpoints FOR EACH ROW EXECUTE FUNCTION palaco_attestation_succession.guard();
DROP TRIGGER IF EXISTS succession_immutable ON palaco_attestation_succession.checkpoints;
CREATE TRIGGER succession_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_attestation_succession.checkpoints FOR EACH STATEMENT EXECUTE FUNCTION palaco_attestation_succession.guard();
REVOKE ALL ON SCHEMA palaco_attestation_succession FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_attestation_succession FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_attestation_succession FROM PUBLIC;
COMMIT;
