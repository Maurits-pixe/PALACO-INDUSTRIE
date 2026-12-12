-- v7.7 draft: complete evidence persistence; trusted gate still verifies signatures.
BEGIN;
CREATE TABLE IF NOT EXISTS palaco_commit_challenge.forensic_dossiers(
 challenge text PRIMARY KEY REFERENCES palaco_commit_challenge.consumption_proofs(challenge),
 dossier jsonb NOT NULL CHECK(jsonb_typeof(dossier)='object' AND octet_length(dossier::text)<=4194304),
 CHECK((dossier #>> '{expected,challenge}') IS NOT DISTINCT FROM challenge)
);
DROP TRIGGER IF EXISTS immutable_dossiers ON palaco_commit_challenge.forensic_dossiers;
CREATE TRIGGER immutable_dossiers BEFORE UPDATE OR DELETE OR TRUNCATE
 ON palaco_commit_challenge.forensic_dossiers FOR EACH STATEMENT
 EXECUTE FUNCTION palaco_commit_challenge.immutable();
REVOKE ALL ON palaco_commit_challenge.forensic_dossiers FROM PUBLIC,palaco_challenge_gate_v74,palaco_challenge_issuer_v74,palaco_challenge_reader_v74;
GRANT SELECT ON palaco_commit_challenge.forensic_dossiers TO palaco_challenge_reader_v74,palaco_challenge_gate_v74;
CREATE OR REPLACE FUNCTION palaco_commit_challenge.consume_with_dossier(
 p_challenge text,p_binding text,p_checkpoint_digest text,p_revision bigint,p_proof_digest text,p_dossier jsonb)
RETURNS TABLE(challenge text,binding text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,pg_temp AS $$
BEGIN
 IF p_dossier IS NULL OR jsonb_typeof(p_dossier)<>'object'
 OR octet_length(p_dossier::text)>4194304
 OR (p_dossier #>> '{expected,challenge}') IS DISTINCT FROM p_challenge
 OR (p_dossier #>> '{pin,digest}') IS DISTINCT FROM p_checkpoint_digest
 OR (p_dossier #>> '{pin,revision}') IS DISTINCT FROM p_revision::text
 OR jsonb_typeof(p_dossier->'observations') IS DISTINCT FROM 'array'
 OR jsonb_typeof(p_dossier->'rows') IS DISTINCT FROM 'array'
 THEN RAISE EXCEPTION 'invalid dossier' USING ERRCODE='22023'; END IF;
 IF jsonb_array_length(p_dossier->'observations')<>2 OR jsonb_array_length(p_dossier->'rows')>10000
 THEN RAISE EXCEPTION 'invalid dossier bounds' USING ERRCODE='22023'; END IF;
 PERFORM 1 FROM palaco_commit_challenge.consume_with_proof(p_challenge,p_binding,p_checkpoint_digest,p_revision,p_proof_digest);
 IF NOT FOUND THEN RETURN; END IF;
 INSERT INTO palaco_commit_challenge.forensic_dossiers VALUES(p_challenge,p_dossier);
 RETURN QUERY SELECT p_challenge,p_binding;
END $$;
REVOKE ALL ON FUNCTION palaco_commit_challenge.consume_with_dossier(text,text,text,bigint,text,jsonb) FROM PUBLIC,palaco_challenge_issuer_v74,palaco_challenge_reader_v74;
REVOKE EXECUTE ON FUNCTION palaco_commit_challenge.consume_with_proof(text,text,text,bigint,text) FROM palaco_challenge_gate_v74;
GRANT EXECUTE ON FUNCTION palaco_commit_challenge.consume_with_dossier(text,text,text,bigint,text,jsonb) TO palaco_challenge_gate_v74;
COMMIT;
