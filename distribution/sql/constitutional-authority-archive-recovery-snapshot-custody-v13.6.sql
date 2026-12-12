-- v13.6 draft: durable historical recovery snapshots and signed checkpoint custody.
-- Separate schema supports a separately provisioned custody database.
-- Trusted application must verify v13.2 snapshot and v13.3 witnesses before append.
BEGIN;
CREATE SCHEMA palaco_recovery_snapshot_custody;
CREATE TABLE palaco_recovery_snapshot_custody.checkpoints(
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 registry_id text NOT NULL CHECK(registry_id ~ '^[a-z][a-z0-9._-]{2,79}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 previous_digest text NOT NULL CHECK(previous_digest ~ '^[a-f0-9]{64}$'),
 entry_digest text NOT NULL CHECK(entry_digest ~ '^[a-f0-9]{64}$'),
 snapshot_digest text NOT NULL CHECK(snapshot_digest ~ '^[a-f0-9]{64}$'),
 record_count integer NOT NULL CHECK(record_count BETWEEN 0 AND 10000),
 intent_count integer NOT NULL CHECK(intent_count BETWEEN 0 AND record_count),
 challenge_count integer NOT NULL CHECK(challenge_count BETWEEN 0 AND record_count),
 consumed_count integer NOT NULL CHECK(consumed_count BETWEEN 0 AND challenge_count),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=16384),
 snapshot_rows jsonb NOT NULL CHECK(jsonb_typeof(snapshot_rows)='array' AND octet_length(snapshot_rows::text)<=67108864),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(database_id,registry_id,revision),
 UNIQUE(database_id,registry_id,entry_digest)
);
CREATE FUNCTION palaco_recovery_snapshot_custody.guard()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'immutable recovery snapshot custody' USING ERRCODE='23514'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF NEW.database_id IS NULL OR NEW.registry_id IS NULL THEN RAISE EXCEPTION 'missing scope' USING ERRCODE='23514'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(NEW.database_id,NEW.registry_id)::text,13600));
 SELECT revision,entry_digest,record_count,intent_count,challenge_count,consumed_count INTO prior
 FROM palaco_recovery_snapshot_custody.checkpoints
 WHERE database_id=NEW.database_id AND registry_id=NEW.registry_id ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND THEN
  IF NEW.revision<>1 OR NEW.previous_digest<>repeat('0',64) THEN RAISE EXCEPTION 'invalid genesis' USING ERRCODE='23514'; END IF;
 ELSIF NEW.revision<>prior.revision+1 OR NEW.previous_digest<>prior.entry_digest
  OR NEW.record_count<prior.record_count OR NEW.intent_count<prior.intent_count
  OR NEW.challenge_count<prior.challenge_count OR NEW.consumed_count<prior.consumed_count
 THEN RAISE EXCEPTION 'snapshot succession conflict' USING ERRCODE='23514'; END IF;
 IF (NEW.evidence->>'databaseId') IS DISTINCT FROM NEW.database_id
 OR (NEW.evidence->>'registryId') IS DISTINCT FROM NEW.registry_id
 OR (NEW.evidence->>'revision') IS DISTINCT FROM NEW.revision::text
 OR (NEW.evidence->>'previousDigest') IS DISTINCT FROM NEW.previous_digest
 OR (NEW.evidence->>'snapshotDigest') IS DISTINCT FROM NEW.snapshot_digest
 OR (NEW.evidence->>'count') IS DISTINCT FROM NEW.record_count::text
 OR (NEW.evidence->>'intents') IS DISTINCT FROM NEW.intent_count::text
 OR (NEW.evidence->>'challenges') IS DISTINCT FROM NEW.challenge_count::text
 OR (NEW.evidence->>'consumed') IS DISTINCT FROM NEW.consumed_count::text
 OR jsonb_typeof(NEW.evidence->'witnesses') IS DISTINCT FROM 'array'
 OR jsonb_typeof(NEW.snapshot_rows) IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'snapshot envelope mismatch' USING ERRCODE='23514'; END IF;
 IF jsonb_array_length(NEW.evidence->'witnesses')<>2 OR jsonb_array_length(NEW.snapshot_rows)<>NEW.record_count THEN
  RAISE EXCEPTION 'snapshot cardinality mismatch' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER custody_insert BEFORE INSERT ON palaco_recovery_snapshot_custody.checkpoints FOR EACH ROW EXECUTE FUNCTION palaco_recovery_snapshot_custody.guard();
CREATE TRIGGER custody_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_recovery_snapshot_custody.checkpoints FOR EACH STATEMENT EXECUTE FUNCTION palaco_recovery_snapshot_custody.guard();
REVOKE ALL ON SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_recovery_snapshot_custody FROM PUBLIC;
COMMIT;
-- No runtime grants. SQL does not independently compute the v13.2 snapshot hash,
-- verify Ed25519 or establish external custody. Those remain explicit prerequisites.
