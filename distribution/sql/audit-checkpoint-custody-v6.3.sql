-- PALACO INDUSTRIE v6.3 separately administered external custodian.
-- CI-only; not a production migration or authority release.
CREATE SCHEMA IF NOT EXISTS palaco_audit_checkpoint_custody;
CREATE TABLE IF NOT EXISTS palaco_audit_checkpoint_custody.receipts(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 sequence bigint NOT NULL CHECK(sequence>=1),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),
 previous_checkpoint_sequence bigint NOT NULL CHECK(previous_checkpoint_sequence>=0),
 previous_checkpoint_digest text NOT NULL CHECK(previous_checkpoint_digest ~ '^[a-f0-9]{64}$'),
 nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 handoff_digest text NOT NULL CHECK(handoff_digest ~ '^[a-f0-9]{64}$'),
 handoff jsonb NOT NULL CHECK(jsonb_typeof(handoff)='object'),
 sender_signature jsonb NOT NULL CHECK(jsonb_typeof(sender_signature)='object'),
 recipient_receipt jsonb NOT NULL CHECK(jsonb_typeof(recipient_receipt)='object'),
 recipient_signature jsonb NOT NULL CHECK(jsonb_typeof(recipient_signature)='object'),
 PRIMARY KEY(namespace,sequence),
 UNIQUE(namespace,nonce),
 UNIQUE(namespace,handoff_digest),
 CHECK(sequence>previous_checkpoint_sequence),
 CHECK(previous_checkpoint_sequence<>0 OR previous_checkpoint_digest=repeat('0',64))
);
CREATE OR REPLACE FUNCTION palaco_audit_checkpoint_custody.guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE latest_sequence bigint; latest_digest text;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'audit custody is immutable' USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(NEW.namespace,6300));
 SELECT sequence,digest INTO latest_sequence,latest_digest
 FROM palaco_audit_checkpoint_custody.receipts
 WHERE namespace=NEW.namespace ORDER BY sequence DESC LIMIT 1;
 IF latest_sequence IS NULL THEN
  IF NEW.previous_checkpoint_sequence<>0 OR
    NEW.previous_checkpoint_digest<>repeat('0',64) THEN
   RAISE EXCEPTION 'audit custody first receipt unpinned'
    USING ERRCODE='23514';
  END IF;
 ELSIF NEW.previous_checkpoint_sequence<>latest_sequence OR
       NEW.previous_checkpoint_digest<>latest_digest OR
       NEW.sequence<=latest_sequence THEN
  RAISE EXCEPTION 'audit custody fork or missing predecessor'
   USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS custody_append_guard
 ON palaco_audit_checkpoint_custody.receipts;
CREATE TRIGGER custody_append_guard BEFORE INSERT
ON palaco_audit_checkpoint_custody.receipts FOR EACH ROW
EXECUTE FUNCTION palaco_audit_checkpoint_custody.guard();
DROP TRIGGER IF EXISTS custody_mutation_guard
 ON palaco_audit_checkpoint_custody.receipts;
CREATE TRIGGER custody_mutation_guard BEFORE UPDATE OR DELETE
ON palaco_audit_checkpoint_custody.receipts FOR EACH ROW
EXECUTE FUNCTION palaco_audit_checkpoint_custody.guard();
DROP TRIGGER IF EXISTS custody_truncate_guard
 ON palaco_audit_checkpoint_custody.receipts;
CREATE TRIGGER custody_truncate_guard BEFORE TRUNCATE
ON palaco_audit_checkpoint_custody.receipts FOR EACH STATEMENT
EXECUTE FUNCTION palaco_audit_checkpoint_custody.guard();
