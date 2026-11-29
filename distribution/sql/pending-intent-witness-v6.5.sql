-- PALACO INDUSTRIE v6.5 independent pending-intent witness snapshots.
-- Disposable CI contract; not a production migration. Signature is checked
-- by independent read-only verifier, never trusted merely because stored.
CREATE SCHEMA IF NOT EXISTS palaco_pending_intent_witness;
CREATE TABLE IF NOT EXISTS palaco_pending_intent_witness.checkpoints(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 checkpoint_number bigint NOT NULL CHECK(checkpoint_number>=1),
 intent_count bigint NOT NULL CHECK(intent_count>=1),
 last_sequence bigint NOT NULL CHECK(last_sequence>=1),
 intent_chain_digest text NOT NULL CHECK(intent_chain_digest ~ '^[a-f0-9]{64}$'),
 witness_id text NOT NULL CHECK(witness_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 observed_at_ms bigint NOT NULL CHECK(observed_at_ms>=0),
 signature text NOT NULL CHECK(signature ~ '^[A-Za-z0-9+/]{86}==$'),
 PRIMARY KEY(namespace,checkpoint_number),
 UNIQUE(namespace,intent_count,intent_chain_digest)
);
CREATE OR REPLACE FUNCTION palaco_pending_intent_witness.guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior_number bigint; prior_count bigint; prior_sequence bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'pending witness checkpoint immutable'
   USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(NEW.namespace,6500));
 SELECT checkpoint_number,intent_count,last_sequence
 INTO prior_number,prior_count,prior_sequence
 FROM palaco_pending_intent_witness.checkpoints
 WHERE namespace=NEW.namespace ORDER BY checkpoint_number DESC LIMIT 1;
 IF prior_number IS NULL THEN
  IF NEW.checkpoint_number<>1 THEN
   RAISE EXCEPTION 'missing witness genesis' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.checkpoint_number<>prior_number+1 OR
  NEW.intent_count<=prior_count OR NEW.last_sequence<=prior_sequence THEN
  RAISE EXCEPTION 'witness rollback or missing sequence'
   USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS witness_insert_guard ON palaco_pending_intent_witness.checkpoints;
CREATE TRIGGER witness_insert_guard BEFORE INSERT
ON palaco_pending_intent_witness.checkpoints FOR EACH ROW
EXECUTE FUNCTION palaco_pending_intent_witness.guard();
DROP TRIGGER IF EXISTS witness_change_guard ON palaco_pending_intent_witness.checkpoints;
CREATE TRIGGER witness_change_guard BEFORE UPDATE OR DELETE
ON palaco_pending_intent_witness.checkpoints FOR EACH ROW
EXECUTE FUNCTION palaco_pending_intent_witness.guard();
DROP TRIGGER IF EXISTS witness_truncate_guard ON palaco_pending_intent_witness.checkpoints;
CREATE TRIGGER witness_truncate_guard BEFORE TRUNCATE
ON palaco_pending_intent_witness.checkpoints FOR EACH STATEMENT
EXECUTE FUNCTION palaco_pending_intent_witness.guard();
