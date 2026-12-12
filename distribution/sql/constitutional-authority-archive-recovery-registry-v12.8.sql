-- v12.8 draft: immutable signed intent custody and one-use recovery challenge.
-- SQL validates envelope bindings; trusted application must verify v12.7 signatures.
BEGIN;
CREATE SCHEMA palaco_archive_recovery;
CREATE TABLE palaco_archive_recovery.intents(
 signed_intent_digest text PRIMARY KEY CHECK(signed_intent_digest ~ '^[a-f0-9]{64}$'),
 attempt_id text NOT NULL UNIQUE CHECK(attempt_id ~ '^[a-f0-9]{64}$'),
 intent_digest text NOT NULL CHECK(intent_digest ~ '^[a-f0-9]{64}$'),
 database_id text NOT NULL CHECK(database_id ~ '^[A-Za-z0-9._-]{1,128}$'),
 registry_id text NOT NULL CHECK(registry_id ~ '^[a-z][a-z0-9._-]{2,79}$'),
 revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 10000),
 envelope jsonb NOT NULL CHECK(jsonb_typeof(envelope)='object' AND octet_length(envelope::text)<=32768),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 CHECK((envelope->>'attemptId') IS NOT DISTINCT FROM attempt_id),
 CHECK((envelope->>'intentDigest') IS NOT DISTINCT FROM intent_digest),
 CHECK((envelope->'checkpoint'->>'databaseId') IS NOT DISTINCT FROM database_id),
 CHECK((envelope->'checkpoint'->>'registryId') IS NOT DISTINCT FROM registry_id),
 CHECK((envelope->'checkpoint'->>'revision') IS NOT DISTINCT FROM revision::text),
 CHECK(COALESCE(envelope->>'signature','') ~ '^[A-Za-z0-9+/]{86}==$')
);
CREATE TABLE palaco_archive_recovery.challenges(
 challenge text PRIMARY KEY CHECK(challenge ~ '^[a-f0-9]{64}$'),
 signed_intent_digest text NOT NULL REFERENCES palaco_archive_recovery.intents(signed_intent_digest),
 observed_revision bigint NOT NULL CHECK(observed_revision BETWEEN 1 AND 10000),
 observed_head_digest text NOT NULL CHECK(observed_head_digest ~ '^[a-f0-9]{64}$'),
 issued_at timestamptz NOT NULL,
 expires_at timestamptz NOT NULL CHECK(expires_at>issued_at AND expires_at<=issued_at+interval '10 minutes'),
 UNIQUE(challenge,signed_intent_digest)
);
CREATE TABLE palaco_archive_recovery.receipts(
 challenge text PRIMARY KEY,
 signed_intent_digest text NOT NULL,
 receipt_digest text NOT NULL CHECK(receipt_digest ~ '^[a-f0-9]{64}$'),
 receipts jsonb NOT NULL CHECK(jsonb_typeof(receipts)='array' AND octet_length(receipts::text)<=32768),
 recorded_at timestamptz NOT NULL,
 FOREIGN KEY(challenge,signed_intent_digest) REFERENCES palaco_archive_recovery.challenges(challenge,signed_intent_digest)
);
CREATE FUNCTION palaco_archive_recovery.immutable()
RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 RAISE EXCEPTION 'immutable recovery history' USING ERRCODE='23514';
END $$;
CREATE TRIGGER immutable_intents BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_archive_recovery.intents FOR EACH STATEMENT EXECUTE FUNCTION palaco_archive_recovery.immutable();
CREATE TRIGGER immutable_challenges BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_archive_recovery.challenges FOR EACH STATEMENT EXECUTE FUNCTION palaco_archive_recovery.immutable();
CREATE TRIGGER immutable_receipts BEFORE UPDATE OR DELETE OR TRUNCATE ON palaco_archive_recovery.receipts FOR EACH STATEMENT EXECUTE FUNCTION palaco_archive_recovery.immutable();
CREATE FUNCTION palaco_archive_recovery.issue(p_challenge text,p_signed text,p_revision bigint,p_head text)
RETURNS TABLE(challenge text) LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE t timestamptz;
BEGIN
 t:=clock_timestamp();
 RETURN QUERY INSERT INTO palaco_archive_recovery.challenges AS c
 SELECT p_challenge,i.signed_intent_digest,p_revision,p_head,t,t+interval '10 minutes'
 FROM palaco_archive_recovery.intents i WHERE i.signed_intent_digest=p_signed AND p_revision>=i.revision
 ON CONFLICT ON CONSTRAINT challenges_pkey DO NOTHING RETURNING c.challenge;
END $$;
CREATE FUNCTION palaco_archive_recovery.consume(p_challenge text,p_signed text,p_digest text,p_receipts jsonb)
RETURNS TABLE(challenge text,receipt_digest text) LANGUAGE plpgsql SET search_path=pg_catalog,pg_temp AS $$
DECLARE c palaco_archive_recovery.challenges%ROWTYPE; i palaco_archive_recovery.intents%ROWTYPE; r jsonb; t timestamptz;
BEGIN
 IF p_receipts IS NULL OR jsonb_typeof(p_receipts) IS DISTINCT FROM 'array' OR octet_length(p_receipts::text)>32768 THEN RAISE EXCEPTION 'invalid receipt envelope' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_receipts)<>2 THEN RAISE EXCEPTION 'two receipts required' USING ERRCODE='22023'; END IF;
 SELECT * INTO c FROM palaco_archive_recovery.challenges x WHERE x.challenge=p_challenge AND x.signed_intent_digest=p_signed;
 IF NOT FOUND THEN RETURN; END IF;
 SELECT * INTO STRICT i FROM palaco_archive_recovery.intents x WHERE x.signed_intent_digest=p_signed;
 FOR r IN SELECT value FROM jsonb_array_elements(p_receipts) LOOP
  IF jsonb_typeof(r) IS DISTINCT FROM 'object'
   OR (r->>'challenge') IS DISTINCT FROM c.challenge
   OR (r->>'signedIntentDigest') IS DISTINCT FROM i.signed_intent_digest
   OR (r->>'intentDigest') IS DISTINCT FROM i.intent_digest
   OR (r->>'databaseId') IS DISTINCT FROM i.database_id
   OR (r->>'registryId') IS DISTINCT FROM i.registry_id
   OR (r->>'revision') IS DISTINCT FROM i.revision::text
   OR (r->>'observedRevision') IS DISTINCT FROM c.observed_revision::text
   OR (r->>'observedHeadDigest') IS DISTINCT FROM c.observed_head_digest
   OR (r->>'status') IS DISTINCT FROM 'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW'
   OR COALESCE(r->>'entryDigest','') !~ '^[a-f0-9]{64}$'
   OR COALESCE(r->>'observerId','') !~ '^[A-Za-z0-9._-]{1,128}$'
   OR COALESCE(r->>'keyId','') !~ '^[A-Za-z0-9._-]{1,128}$'
   OR COALESCE(r->>'signature','') !~ '^[A-Za-z0-9+/]{86}==$'
   OR (r->>'observerId') IS NOT DISTINCT FROM (i.envelope->>'custodianId')
  THEN RAISE EXCEPTION 'receipt binding mismatch' USING ERRCODE='22023'; END IF;
 END LOOP;
 IF (p_receipts->0->>'observerId') IS NOT DISTINCT FROM (p_receipts->1->>'observerId')
 OR (p_receipts->0->>'entryDigest') IS DISTINCT FROM (p_receipts->1->>'entryDigest')
 THEN RAISE EXCEPTION 'receipt independence or entry mismatch' USING ERRCODE='22023'; END IF;
 -- Serialize competing consumers before checking expiry; never accept an expired waiter.
 PERFORM pg_advisory_xact_lock(hashtextextended(p_challenge,12800));
 t:=clock_timestamp();
 IF t<c.issued_at OR t>=c.expires_at THEN RETURN; END IF;
 RETURN QUERY INSERT INTO palaco_archive_recovery.receipts AS e
 VALUES(p_challenge,p_signed,p_digest,p_receipts,t)
 ON CONFLICT ON CONSTRAINT receipts_pkey DO NOTHING RETURNING e.challenge,e.receipt_digest;
END $$;
REVOKE ALL ON SCHEMA palaco_archive_recovery FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA palaco_archive_recovery FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA palaco_archive_recovery FROM PUBLIC;
COMMIT;
-- No runtime grants. Separate principals, signature verification, external custody and CI follow.
