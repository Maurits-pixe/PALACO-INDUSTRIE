-- v22.4 draft: separate durable constitutional privilege evidence custody.
-- SQL validates structure and local succession, not cryptographic authenticity.
-- Requires independent v22.0/v22.1/v22.2 verification before any append.
BEGIN;
CREATE SCHEMA palaco_privilege_evidence_custody;
CREATE TABLE palaco_privilege_evidence_custody.checkpoints(
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 registry_id text NOT NULL CHECK(registry_id ~ '^[a-z][a-z0-9._-]{2,79}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 previous_digest text NOT NULL CHECK(previous_digest ~ '^[a-f0-9]{64}$'),
 entry_digest text NOT NULL CHECK(entry_digest ~ '^[a-f0-9]{64}$'),
 snapshot_digest text NOT NULL CHECK(snapshot_digest ~ '^[a-f0-9]{64}$'),
 record_count integer NOT NULL CHECK(record_count BETWEEN 0 AND 10000),
 pending_count integer NOT NULL CHECK(pending_count BETWEEN 0 AND record_count),
 consumed_count integer NOT NULL CHECK(consumed_count BETWEEN 0 AND record_count),
 legacy_count integer NOT NULL CHECK(legacy_count BETWEEN 0 AND consumed_count),
 current_count integer NOT NULL CHECK(current_count BETWEEN 0 AND consumed_count),
 evidence jsonb NOT NULL CHECK(jsonb_typeof(evidence)='object' AND octet_length(evidence::text)<=16384),
 snapshot_rows jsonb NOT NULL CHECK(jsonb_typeof(snapshot_rows)='array' AND octet_length(snapshot_rows::text)<=67108864),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK(pending_count+consumed_count=record_count),
 CHECK(legacy_count+current_count=consumed_count),
 PRIMARY KEY(database_id,registry_id,revision),
 UNIQUE(database_id,registry_id,entry_digest)
);
CREATE FUNCTION palaco_privilege_evidence_custody.guard()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior record; counts record;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'immutable constitutional privilege evidence custody' USING ERRCODE='23514'; END IF;
 IF current_setting('transaction_isolation')<>'read committed' THEN
  RAISE EXCEPTION 'read committed required' USING ERRCODE='25001'; END IF;
 IF NEW.database_id IS NULL OR NEW.registry_id IS NULL THEN RAISE EXCEPTION 'missing scope' USING ERRCODE='23514'; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array(NEW.database_id,NEW.registry_id)::text,22400));
 SELECT revision,entry_digest,record_count,consumed_count,legacy_count,current_count INTO prior
 FROM palaco_privilege_evidence_custody.checkpoints
 WHERE database_id=NEW.database_id AND registry_id=NEW.registry_id ORDER BY revision DESC LIMIT 1;
 IF NOT FOUND THEN
  IF NEW.revision<>1 OR NEW.previous_digest<>repeat('0',64) THEN RAISE EXCEPTION 'invalid genesis' USING ERRCODE='23514'; END IF;
 ELSIF NEW.revision<>prior.revision+1 OR NEW.previous_digest<>prior.entry_digest
  OR NEW.record_count<prior.record_count OR NEW.consumed_count<prior.consumed_count
  OR NEW.legacy_count<prior.legacy_count OR NEW.current_count<prior.current_count
 THEN RAISE EXCEPTION 'constitutional privilege evidence succession conflict' USING ERRCODE='23514'; END IF;
 IF (SELECT count(*) FROM jsonb_object_keys(NEW.evidence))<>11
 OR (NEW.evidence->>'databaseId') IS DISTINCT FROM NEW.database_id
 OR (NEW.evidence->>'registryId') IS DISTINCT FROM NEW.registry_id
 OR (NEW.evidence->>'revision') IS DISTINCT FROM NEW.revision::text
 OR (NEW.evidence->>'previousDigest') IS DISTINCT FROM NEW.previous_digest
 OR (NEW.evidence->>'snapshotDigest') IS DISTINCT FROM NEW.snapshot_digest
 OR (NEW.evidence->>'count') IS DISTINCT FROM NEW.record_count::text
 OR (NEW.evidence->>'pending') IS DISTINCT FROM NEW.pending_count::text
 OR (NEW.evidence->>'consumed') IS DISTINCT FROM NEW.consumed_count::text
 OR (NEW.evidence->>'legacyCount') IS DISTINCT FROM NEW.legacy_count::text
 OR (NEW.evidence->>'currentCount') IS DISTINCT FROM NEW.current_count::text
 OR jsonb_typeof(NEW.evidence->'witnesses') IS DISTINCT FROM 'array'
 OR jsonb_typeof(NEW.snapshot_rows) IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'constitutional privilege evidence envelope mismatch' USING ERRCODE='23514'; END IF;
 IF jsonb_array_length(NEW.evidence->'witnesses')<>2 OR jsonb_array_length(NEW.snapshot_rows)<>NEW.record_count THEN
  RAISE EXCEPTION 'constitutional privilege evidence cardinality mismatch' USING ERRCODE='23514'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.evidence->'witnesses') w
  WHERE jsonb_typeof(w) IS DISTINCT FROM 'object'
  OR (SELECT count(*) FROM jsonb_object_keys(CASE WHEN jsonb_typeof(w)='object' THEN w ELSE '{}'::jsonb END))<>3
  OR COALESCE(w->>'identityId','') !~ '^[A-Za-z0-9._-]{1,128}$'
  OR COALESCE(w->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
  OR COALESCE(w->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$')
 OR (NEW.evidence->'witnesses'->0->>'identityId') COLLATE "C">=(NEW.evidence->'witnesses'->1->>'identityId') COLLATE "C"
 THEN RAISE EXCEPTION 'invalid witness structure' USING ERRCODE='23514'; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(NEW.snapshot_rows) r
  WHERE jsonb_typeof(r) IS DISTINCT FROM 'object'
  OR (SELECT count(*) FROM jsonb_object_keys(CASE WHEN jsonb_typeof(r)='object' THEN r ELSE '{}'::jsonb END))<>15
  OR (r->>'database_id') IS DISTINCT FROM NEW.database_id
  OR (r->>'registry_id') IS DISTINCT FROM NEW.registry_id
  OR COALESCE(r->>'challenge','') !~ '^[a-f0-9]{64}$'
  OR COALESCE(r->>'protocol','') NOT IN ('20.8','21.5')
  OR NOT (r ?& ARRAY['challenge','database_id','registry_id','revision','head_digest','protocol','issued_at','expires_at','evidence_challenge','evidence_protocol','report_digest','report','recorded_at','valid_window','within_window'])
  OR (r->>'evidence_challenge' IS NULL AND (r->'evidence_protocol' IS DISTINCT FROM 'null'::jsonb OR r->'report_digest' IS DISTINCT FROM 'null'::jsonb OR r->'report' IS DISTINCT FROM 'null'::jsonb OR r->'recorded_at' IS DISTINCT FROM 'null'::jsonb OR r->'within_window' IS DISTINCT FROM 'null'::jsonb))
  OR (r->>'evidence_challenge' IS NOT NULL AND ((r->>'evidence_challenge') IS DISTINCT FROM (r->>'challenge') OR (r->>'evidence_protocol') IS DISTINCT FROM (r->>'protocol') OR (r->'report'->>'protocol') IS DISTINCT FROM (r->>'protocol'))))
 THEN RAISE EXCEPTION 'invalid snapshot row scope or linkage' USING ERRCODE='23514'; END IF;
 SELECT count(DISTINCT r->>'challenge') AS unique_count,
 count(*) FILTER(WHERE r->>'evidence_challenge' IS NULL) AS pending,
 count(*) FILTER(WHERE r->>'evidence_challenge' IS NOT NULL AND r->>'protocol'='20.8') AS legacy,
 count(*) FILTER(WHERE r->>'evidence_challenge' IS NOT NULL AND r->>'protocol'='21.5') AS modern
 INTO counts FROM jsonb_array_elements(NEW.snapshot_rows) r;
 IF counts.unique_count<>NEW.record_count OR counts.pending<>NEW.pending_count OR counts.legacy<>NEW.legacy_count OR counts.modern<>NEW.current_count
 THEN RAISE EXCEPTION 'snapshot count mismatch' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER custody_insert BEFORE INSERT ON palaco_privilege_evidence_custody.checkpoints FOR EACH ROW EXECUTE FUNCTION palaco_privilege_evidence_custody.guard();
CREATE TRIGGER custody_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_privilege_evidence_custody.checkpoints FOR EACH STATEMENT EXECUTE FUNCTION palaco_privilege_evidence_custody.guard();
REVOKE ALL ON SCHEMA palaco_privilege_evidence_custody FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_privilege_evidence_custody FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_privilege_evidence_custody FROM PUBLIC;
COMMIT;
-- No runtime grants. SQL does not prove individual historical record continuity,
-- verify Ed25519 or recompute canonical digests. Independent application verification
-- and externally anchored custody remain mandatory; privileged rollback is out of scope.
