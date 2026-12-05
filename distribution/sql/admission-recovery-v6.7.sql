-- PALACO INDUSTRIE v6.7 durable recovery ticket, CI-only.
-- Ticket admission precedes a possible cross-database independent receipt.
-- No updateable "settled" bit and no automatic recovery authority.
CREATE SCHEMA IF NOT EXISTS palaco_admission_recovery;
CREATE TABLE IF NOT EXISTS palaco_admission_recovery.tickets(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 ordinal bigint NOT NULL CHECK(ordinal>=1),
 intent_sequence bigint NOT NULL CHECK(intent_sequence>=1),
 intent_entry_digest text NOT NULL CHECK(intent_entry_digest ~ '^[a-f0-9]{64}$'),
 expected_prior_receipt_digest text NOT NULL
  CHECK(expected_prior_receipt_digest ~ '^[a-f0-9]{64}$'),
 ticket_digest text NOT NULL CHECK(ticket_digest ~ '^[a-f0-9]{64}$'),
 created_at_ms bigint NOT NULL CHECK(created_at_ms>=0),
 PRIMARY KEY(namespace,ordinal),
 UNIQUE(namespace,intent_sequence),
 UNIQUE(namespace,ticket_digest)
);
CREATE OR REPLACE FUNCTION palaco_admission_recovery.guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE previous_ordinal bigint; previous_sequence bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'recovery tickets immutable' USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(NEW.namespace,6700));
 SELECT ordinal,intent_sequence INTO previous_ordinal,previous_sequence
 FROM palaco_admission_recovery.tickets
 WHERE namespace=NEW.namespace ORDER BY ordinal DESC LIMIT 1;
 IF previous_ordinal IS NULL THEN
  IF NEW.ordinal<>1 OR
    NEW.expected_prior_receipt_digest<>repeat('0',64) THEN
   RAISE EXCEPTION 'recovery ticket genesis invalid' USING ERRCODE='23514';
  END IF;
 ELSIF NEW.ordinal<>previous_ordinal+1 OR
  NEW.intent_sequence<=previous_sequence THEN
  RAISE EXCEPTION 'recovery ticket missing ordinal or replay' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS recovery_ticket_insert_guard
 ON palaco_admission_recovery.tickets;
CREATE TRIGGER recovery_ticket_insert_guard BEFORE INSERT
ON palaco_admission_recovery.tickets FOR EACH ROW
EXECUTE FUNCTION palaco_admission_recovery.guard();
DROP TRIGGER IF EXISTS recovery_ticket_change_guard
 ON palaco_admission_recovery.tickets;
CREATE TRIGGER recovery_ticket_change_guard BEFORE UPDATE OR DELETE
ON palaco_admission_recovery.tickets FOR EACH ROW
EXECUTE FUNCTION palaco_admission_recovery.guard();
DROP TRIGGER IF EXISTS recovery_ticket_truncate_guard
 ON palaco_admission_recovery.tickets;
CREATE TRIGGER recovery_ticket_truncate_guard BEFORE TRUNCATE
ON palaco_admission_recovery.tickets FOR EACH STATEMENT
EXECUTE FUNCTION palaco_admission_recovery.guard();
