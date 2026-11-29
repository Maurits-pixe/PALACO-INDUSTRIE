-- v6.6 independently witnessed, append-only admission receipt per durable intent.
-- CI only, not a production migration; signature checked outside PostgreSQL.
CREATE SCHEMA IF NOT EXISTS palaco_pending_intent_admission;
CREATE TABLE IF NOT EXISTS palaco_pending_intent_admission.receipts(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 ordinal bigint NOT NULL CHECK(ordinal>=1),
 intent_sequence bigint NOT NULL CHECK(intent_sequence>=1),
 intent_entry_digest text NOT NULL CHECK(intent_entry_digest ~ '^[a-f0-9]{64}$'),
 intent_chain_digest text NOT NULL CHECK(intent_chain_digest ~ '^[a-f0-9]{64}$'),
 previous_receipt_digest text NOT NULL CHECK(previous_receipt_digest ~ '^[a-f0-9]{64}$'),
 witness_id text NOT NULL CHECK(witness_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 key_id text NOT NULL CHECK(key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 observed_at_ms bigint NOT NULL CHECK(observed_at_ms>=0),
 signature text NOT NULL CHECK(signature ~ '^[A-Za-z0-9+/]{86}==$'),
 receipt_digest text NOT NULL CHECK(receipt_digest ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(namespace,ordinal),
 UNIQUE(namespace,intent_sequence),
 UNIQUE(namespace,receipt_digest)
);
CREATE OR REPLACE FUNCTION palaco_pending_intent_admission.guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior_ordinal bigint; prior_sequence bigint; prior_digest text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'admission receipt immutable' USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(NEW.namespace,6600));
 SELECT ordinal,intent_sequence,receipt_digest
 INTO prior_ordinal,prior_sequence,prior_digest
 FROM palaco_pending_intent_admission.receipts
 WHERE namespace=NEW.namespace ORDER BY ordinal DESC LIMIT 1;
 IF prior_ordinal IS NULL THEN
  IF NEW.ordinal<>1 OR NEW.previous_receipt_digest<>repeat('0',64) THEN
   RAISE EXCEPTION 'missing admission genesis' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.ordinal<>prior_ordinal+1 OR
  NEW.intent_sequence<=prior_sequence OR
  NEW.previous_receipt_digest<>prior_digest THEN
  RAISE EXCEPTION 'admission sequence gap, replay or fork' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS admission_append_guard ON palaco_pending_intent_admission.receipts;
CREATE TRIGGER admission_append_guard BEFORE INSERT
ON palaco_pending_intent_admission.receipts FOR EACH ROW
EXECUTE FUNCTION palaco_pending_intent_admission.guard();
DROP TRIGGER IF EXISTS admission_change_guard ON palaco_pending_intent_admission.receipts;
CREATE TRIGGER admission_change_guard BEFORE UPDATE OR DELETE
ON palaco_pending_intent_admission.receipts FOR EACH ROW
EXECUTE FUNCTION palaco_pending_intent_admission.guard();
DROP TRIGGER IF EXISTS admission_truncate_guard ON palaco_pending_intent_admission.receipts;
CREATE TRIGGER admission_truncate_guard BEFORE TRUNCATE
ON palaco_pending_intent_admission.receipts FOR EACH STATEMENT
EXECUTE FUNCTION palaco_pending_intent_admission.guard();
