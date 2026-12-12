-- v6.4 durable pre-transfer intent. CI-only, never production migration.
-- An intent is immutable even after the remote custodian archives a receipt.
CREATE SCHEMA IF NOT EXISTS palaco_audit_transfer_pending;
CREATE TABLE IF NOT EXISTS palaco_audit_transfer_pending.intents(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 sequence bigint NOT NULL CHECK(sequence>=1),
 digest text NOT NULL CHECK(digest ~ '^[a-f0-9]{64}$'),
 handoff_digest text NOT NULL CHECK(handoff_digest ~ '^[a-f0-9]{64}$'),
 nonce text NOT NULL CHECK(nonce ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$'),
 issued_at_ms bigint NOT NULL CHECK(issued_at_ms>=0),
 due_at_ms bigint NOT NULL CHECK(due_at_ms>issued_at_ms),
 handoff jsonb NOT NULL CHECK(jsonb_typeof(handoff)='object'),
 sender_signature jsonb NOT NULL CHECK(jsonb_typeof(sender_signature)='object'),
 PRIMARY KEY(namespace,sequence),
 UNIQUE(namespace,nonce),
 UNIQUE(namespace,handoff_digest)
);
CREATE OR REPLACE FUNCTION palaco_audit_transfer_pending.reject_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RAISE EXCEPTION 'pending audit transfer intent is immutable' USING ERRCODE='23514';
END;
$$;
DROP TRIGGER IF EXISTS pending_intent_change ON palaco_audit_transfer_pending.intents;
CREATE TRIGGER pending_intent_change BEFORE UPDATE OR DELETE ON
 palaco_audit_transfer_pending.intents FOR EACH ROW
 EXECUTE FUNCTION palaco_audit_transfer_pending.reject_mutation();
DROP TRIGGER IF EXISTS pending_intent_truncate ON palaco_audit_transfer_pending.intents;
CREATE TRIGGER pending_intent_truncate BEFORE TRUNCATE ON
 palaco_audit_transfer_pending.intents FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_audit_transfer_pending.reject_mutation();
