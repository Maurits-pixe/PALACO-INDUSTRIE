-- v6.2 independently verifiable, append-only per-namespace SHA-256 audit chain.
-- Disposable CI contract; not a production migration. Independent pins are
-- held OUTSIDE this database. Caller has only EXECUTE + SELECT as needed.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE SCHEMA IF NOT EXISTS palaco_proof_audit_chain;
CREATE TABLE IF NOT EXISTS palaco_proof_audit_chain.events(
 namespace text NOT NULL CHECK(namespace ~ '^[a-z][a-z0-9._-]{2,79}$'),
 event_sequence bigint NOT NULL CHECK(event_sequence>=1),
 previous_digest text NOT NULL CHECK(previous_digest ~ '^[a-f0-9]{64}$'),
 event_digest text NOT NULL CHECK(event_digest ~ '^[a-f0-9]{64}$'),
 principal_id text NOT NULL CHECK(principal_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$'),
 request_id text CHECK(request_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$'),
 request_digest text CHECK(request_digest ~ '^[a-f0-9]{64}$'),
 timestamp_ms bigint NOT NULL CHECK(timestamp_ms>=0),
 readiness text NOT NULL CHECK(readiness ~ '^[A-Z_]{3,100}$'),
 finding text CHECK(finding ~ '^[A-Z_]{3,100}$'),
 authorization_status text NOT NULL CHECK(authorization_status='DENY'),
 go13_status text NOT NULL CHECK(go13_status='HOLD'),
 PRIMARY KEY(namespace,event_sequence),
 CHECK(event_digest<>previous_digest)
);
CREATE OR REPLACE FUNCTION palaco_proof_audit_chain.reject_mutation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RAISE EXCEPTION 'audit chain immutable' USING ERRCODE='23514';
END;
$$;
DROP TRIGGER IF EXISTS audit_chain_no_change ON palaco_proof_audit_chain.events;
CREATE TRIGGER audit_chain_no_change BEFORE UPDATE OR DELETE
 ON palaco_proof_audit_chain.events FOR EACH ROW
 EXECUTE FUNCTION palaco_proof_audit_chain.reject_mutation();
DROP TRIGGER IF EXISTS audit_chain_no_truncate ON palaco_proof_audit_chain.events;
CREATE TRIGGER audit_chain_no_truncate BEFORE TRUNCATE
 ON palaco_proof_audit_chain.events FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_proof_audit_chain.reject_mutation();

CREATE OR REPLACE FUNCTION palaco_proof_audit_chain.append_event(
 p_namespace text,p_principal text,p_request_id text,p_request_digest text,
 p_timestamp_ms bigint,p_readiness text,p_finding text)
RETURNS TABLE(event_sequence bigint,event_digest text)
LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,pg_temp AS $$
DECLARE prior bigint; prior_hash text; next_sequence bigint;
DECLARE next_hash text; canonical text;
BEGIN
 IF p_namespace !~ '^[a-z][a-z0-9._-]{2,79}$' OR
    p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$' OR
    p_timestamp_ms IS NULL OR p_timestamp_ms<0 OR
    p_readiness IS NULL OR p_readiness !~ '^[A-Z_]{3,100}$' OR
    (p_finding IS NOT NULL AND p_finding !~ '^[A-Z_]{3,100}$') OR
    (p_request_id IS NOT NULL AND p_request_id !~ '^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$') OR
    (p_request_digest IS NOT NULL AND p_request_digest !~ '^[a-f0-9]{64}$')
 THEN
  RAISE EXCEPTION 'invalid proof audit event' USING ERRCODE='23514';
 END IF;
 PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_namespace,6200));
 SELECT e.event_sequence,e.event_digest INTO prior,prior_hash
 FROM palaco_proof_audit_chain.events e
 WHERE e.namespace=p_namespace ORDER BY e.event_sequence DESC LIMIT 1;
 next_sequence:=COALESCE(prior,0)+1;
 prior_hash:=COALESCE(prior_hash,repeat('0',64));
 canonical:=concat_ws(E'\n','PALACO-PROOF-AUDIT-CHAIN-V6.2',
  p_namespace,next_sequence::text,prior_hash,p_principal,
  COALESCE(p_request_id,'-'),COALESCE(p_request_digest,'-'),
  p_timestamp_ms::text,p_readiness,COALESCE(p_finding,'-'),
  'DENY','HOLD')||E'\n';
 next_hash:=encode(public.digest(convert_to(canonical,'UTF8'),'sha256'),'hex');
 INSERT INTO palaco_proof_audit_chain.events(
  namespace,event_sequence,previous_digest,event_digest,
  principal_id,request_id,request_digest,timestamp_ms,readiness,finding,
  authorization_status,go13_status)
 VALUES(p_namespace,next_sequence,prior_hash,next_hash,
  p_principal,p_request_id,p_request_digest,p_timestamp_ms,p_readiness,
  p_finding,'DENY','HOLD');
 event_sequence:=next_sequence;event_digest:=next_hash;
 RETURN NEXT;
END;
$$;
