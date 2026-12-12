-- PALACO INDUSTRIE v6.8 — transactional admission outbox.
-- DRAFT ONLY. Provision next to the primary pending-intent table IN THE SAME
-- PostgreSQL database; external witness receipt remains in a different trust
-- domain. This is NOT a distributed transaction and grants no delivery rights.
CREATE SCHEMA IF NOT EXISTS palaco_admission_outbox;
CREATE TABLE IF NOT EXISTS palaco_admission_outbox.events(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 ordinal bigint NOT NULL CHECK(ordinal>=1),
 intent_sequence bigint NOT NULL CHECK(intent_sequence>=1),
 intent_entry_digest text NOT NULL CHECK(intent_entry_digest ~ '^[a-f0-9]{64}$'),
 ticket_digest text NOT NULL CHECK(ticket_digest ~ '^[a-f0-9]{64}$'),
 expected_prior_receipt_digest text NOT NULL
  CHECK(expected_prior_receipt_digest ~ '^[a-f0-9]{64}$'),
 created_at_ms bigint NOT NULL CHECK(created_at_ms>=0),
 PRIMARY KEY(namespace,ordinal),
 UNIQUE(namespace,intent_sequence),
 UNIQUE(namespace,ticket_digest),
 FOREIGN KEY(namespace,intent_sequence)
  REFERENCES palaco_audit_transfer_pending.intents(namespace,sequence)
);
CREATE OR REPLACE FUNCTION palaco_admission_outbox.guard()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE old_ordinal bigint; old_sequence bigint;
BEGIN
 IF TG_OP<>'INSERT' THEN
  RAISE EXCEPTION 'admission outbox immutable' USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(NEW.namespace,6800));
 SELECT ordinal,intent_sequence INTO old_ordinal,old_sequence
 FROM palaco_admission_outbox.events
 WHERE namespace=NEW.namespace ORDER BY ordinal DESC LIMIT 1;
 IF old_ordinal IS NULL THEN
  IF NEW.ordinal<>1 OR NEW.expected_prior_receipt_digest<>repeat('0',64)
  THEN RAISE EXCEPTION 'outbox genesis invalid' USING ERRCODE='23514'; END IF;
 ELSIF NEW.ordinal<>old_ordinal+1 OR NEW.intent_sequence<=old_sequence
 THEN RAISE EXCEPTION 'outbox sequence gap' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END;
$$;
DROP TRIGGER IF EXISTS outbox_insert_guard ON palaco_admission_outbox.events;
CREATE TRIGGER outbox_insert_guard BEFORE INSERT ON
 palaco_admission_outbox.events FOR EACH ROW
 EXECUTE FUNCTION palaco_admission_outbox.guard();
DROP TRIGGER IF EXISTS outbox_change_guard ON palaco_admission_outbox.events;
CREATE TRIGGER outbox_change_guard BEFORE UPDATE OR DELETE ON
 palaco_admission_outbox.events FOR EACH ROW
 EXECUTE FUNCTION palaco_admission_outbox.guard();
DROP TRIGGER IF EXISTS outbox_truncate_guard ON palaco_admission_outbox.events;
CREATE TRIGGER outbox_truncate_guard BEFORE TRUNCATE ON
 palaco_admission_outbox.events FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_admission_outbox.guard();

-- Revoke the table INSERT capability from the runtime; ONLY the transaction
-- entrypoint should write intent+outbox together. SECURITY DEFINER is scoped
-- to a hardened owner created in production, not a superuser.
CREATE OR REPLACE FUNCTION palaco_admission_outbox.admit_intent(
 p_namespace text,p_sequence bigint,p_digest text,p_handoff_digest text,
 p_nonce text,p_issued_at_ms bigint,p_due_at_ms bigint,
 p_handoff jsonb,p_sender_signature jsonb,p_ordinal bigint,
 p_intent_entry_digest text,p_ticket_digest text,
 p_expected_prior_receipt_digest text,p_created_at_ms bigint)
RETURNS TABLE(out_ordinal bigint,out_ticket_digest text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE r record;
BEGIN
 -- Both writes are one PostgreSQL transaction; exceptions roll everything back.
 IF p_namespace IS NULL OR p_namespace !~ '^[a-z][a-z0-9._-]{2,79}$'
 OR p_sequence IS NULL OR p_sequence<1 OR p_ordinal IS NULL OR p_ordinal<1
 OR p_digest IS NULL OR p_digest !~ '^[a-f0-9]{64}$'
 OR p_handoff_digest IS NULL OR p_handoff_digest !~ '^[a-f0-9]{64}$'
 OR p_nonce IS NULL OR p_nonce !~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'
 OR p_issued_at_ms IS NULL OR p_issued_at_ms<0
 OR p_due_at_ms IS NULL OR p_due_at_ms<=p_issued_at_ms
 OR p_handoff IS NULL OR jsonb_typeof(p_handoff)<>'object'
 OR p_sender_signature IS NULL OR jsonb_typeof(p_sender_signature)<>'object'
 OR p_intent_entry_digest IS NULL OR
    p_intent_entry_digest !~ '^[a-f0-9]{64}$'
 OR p_ticket_digest IS NULL OR p_ticket_digest !~ '^[a-f0-9]{64}$'
 OR p_expected_prior_receipt_digest IS NULL OR
    p_expected_prior_receipt_digest !~ '^[a-f0-9]{64}$'
 OR p_created_at_ms IS NULL OR p_created_at_ms<0
 THEN RAISE EXCEPTION 'outbox request malformed' USING ERRCODE='23514';
 END IF;
 -- Database integrity also links the payload to the admission request; the
 -- cryptographic digests/signatures are validated by the separate JS adapter.
 PERFORM pg_catalog.pg_advisory_xact_lock(
  pg_catalog.hashtextextended(p_namespace,6800));
 INSERT INTO palaco_audit_transfer_pending.intents(
  namespace,sequence,digest,handoff_digest,nonce,issued_at_ms,due_at_ms,
  handoff,sender_signature)
 VALUES(p_namespace,p_sequence,p_digest,p_handoff_digest,p_nonce,
  p_issued_at_ms,p_due_at_ms,p_handoff,p_sender_signature);
 INSERT INTO palaco_admission_outbox.events(
  namespace,ordinal,intent_sequence,intent_entry_digest,ticket_digest,
  expected_prior_receipt_digest,created_at_ms)
 VALUES(p_namespace,p_ordinal,p_sequence,p_intent_entry_digest,p_ticket_digest,
  p_expected_prior_receipt_digest,p_created_at_ms)
 RETURNING ordinal,ticket_digest INTO r;
 out_ordinal:=r.ordinal;out_ticket_digest:=r.ticket_digest;
 RETURN NEXT;
END;
$$;
REVOKE ALL ON FUNCTION palaco_admission_outbox.admit_intent(
 text,bigint,text,text,text,bigint,bigint,jsonb,jsonb,
 bigint,text,text,text,bigint) FROM PUBLIC;
