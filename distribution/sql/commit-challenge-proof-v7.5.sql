-- v7.5 draft: atomic proof recording, not native Ed25519 verification.
BEGIN;
CREATE TABLE IF NOT EXISTS palaco_commit_challenge.consumption_proofs(
 challenge text PRIMARY KEY REFERENCES palaco_commit_challenge.consumed(challenge),
 binding text NOT NULL CHECK(binding ~ '^[a-f0-9]{64}$'),
 checkpoint_digest text NOT NULL CHECK(checkpoint_digest ~ '^[a-f0-9]{64}$'),
 checkpoint_revision bigint NOT NULL CHECK(checkpoint_revision>0),
 proof_digest text NOT NULL CHECK(proof_digest ~ '^[a-f0-9]{64}$')
);
DROP TRIGGER IF EXISTS immutable_proofs ON palaco_commit_challenge.consumption_proofs;
CREATE TRIGGER immutable_proofs BEFORE UPDATE OR DELETE OR TRUNCATE
 ON palaco_commit_challenge.consumption_proofs FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_commit_challenge.immutable();
REVOKE ALL ON palaco_commit_challenge.consumption_proofs FROM PUBLIC,palaco_challenge_gate_v74,palaco_challenge_issuer_v74,palaco_challenge_reader_v74;
GRANT SELECT ON palaco_commit_challenge.consumption_proofs TO palaco_challenge_reader_v74,palaco_challenge_gate_v74;
REVOKE INSERT ON palaco_commit_challenge.consumed FROM palaco_challenge_gate_v74;
CREATE OR REPLACE FUNCTION palaco_commit_challenge.consume_with_proof(
 p_challenge text,p_binding text,p_checkpoint_digest text,p_revision bigint,p_proof_digest text)
RETURNS TABLE(challenge text,binding text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF p_challenge IS NULL OR p_binding IS NULL OR p_checkpoint_digest IS NULL OR p_revision IS NULL OR p_proof_digest IS NULL
 OR p_challenge !~ '^[a-f0-9]{64}$' OR p_binding !~ '^[a-f0-9]{64}$'
 OR p_checkpoint_digest !~ '^[a-f0-9]{64}$' OR p_proof_digest !~ '^[a-f0-9]{64}$' OR p_revision<1
 THEN RAISE EXCEPTION 'invalid proof envelope' USING ERRCODE='22023'; END IF;
 PERFORM palaco_commit_challenge.lock_for_gate();
 INSERT INTO palaco_commit_challenge.consumed AS c(challenge,binding)
 SELECT i.challenge,i.binding FROM palaco_commit_challenge.issued i
 WHERE i.challenge=p_challenge AND i.binding=p_binding
 ON CONFLICT ON CONSTRAINT consumed_pkey DO NOTHING;
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO palaco_commit_challenge.consumption_proofs
 VALUES(p_challenge,p_binding,p_checkpoint_digest,p_revision,p_proof_digest);
 RETURN QUERY SELECT p_challenge,p_binding;
END $$;
REVOKE ALL ON FUNCTION palaco_commit_challenge.consume_with_proof(text,text,text,bigint,text) FROM PUBLIC,palaco_challenge_issuer_v74,palaco_challenge_reader_v74;
GRANT EXECUTE ON FUNCTION palaco_commit_challenge.consume_with_proof(text,text,text,bigint,text) TO palaco_challenge_gate_v74;
COMMIT;
