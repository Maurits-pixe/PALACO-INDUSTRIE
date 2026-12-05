"use strict";
// PALACO INDUSTRIE v203 — SQLite trigger gate for unprivileged nonce writers.
// SQLite is embedded: privileged clients can DROP TRIGGER or change the file.
// These checks are a narrower guard, not an OS-enforced security principal.
const {DurableNonceRegistry}=require("./v200-durable-recipient-nonce");
const {MandatorySnapshotGate}=require("./v202-mandatory-snapshot-gate");
const DOMAIN="PALACO-INDUSTRIE/v203/sqlite-writer-boundary/1";
function deny(s){throw new Error("DENY: "+s);}
const TRIGGERS=Object.freeze([
 "v203_nonce_insert_requires_issue",
 "v203_nonce_update_requires_consume",
 "v203_nonce_delete_denied"
]);
function assertInstalled(db){
 const rows=db.prepare("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND name LIKE 'v203_nonce_%' ORDER BY name").all();
 if(rows.length!==TRIGGERS.length||TRIGGERS.some(name=>!rows.some(r=>r.name===name)))
  deny("required writer boundary triggers missing");
 return rows;
}
function installWriterBoundary(gate,history,trust,pin){
 if(!(gate instanceof MandatorySnapshotGate)||!(gate.registry instanceof DurableNonceRegistry))
  deny("requires signed v202 gate");
 gate.checkReady(history,trust,pin);
 const db=gate.db;
 db.exec("BEGIN IMMEDIATE");
 try{
  const fresh=gate.state();
  if(!fresh||fresh.status!=="READY"||gate.registry.snapshot()!==fresh.snapshot)
   deny("cannot install without stable attested baseline");
  if(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name LIKE 'v203_nonce_%'").get().n!==0)
   deny("writer boundary already exists or partial trigger set");
  // An unprivileged caller of the old v200 API cannot create or consume a
  // nonce unless v202 has first recorded the exact intended pending operation.
  db.exec(`CREATE TRIGGER v203_nonce_insert_requires_issue
   BEFORE INSERT ON v200_challenges
   BEGIN
    SELECT RAISE(ABORT,'DENY: v203 insert requires pending signed-snapshot gate')
    WHERE NOT EXISTS(
      SELECT 1 FROM v202_barrier
      WHERE singleton=1 AND status='PENDING'
      AND pending_op='issue' AND pending_nonce=NEW.nonce
    ) OR NEW.state!='PENDING' OR NEW.receipt_signature IS NOT NULL;
   END;
   CREATE TRIGGER v203_nonce_update_requires_consume
   BEFORE UPDATE ON v200_challenges
   BEGIN
    SELECT RAISE(ABORT,'DENY: v203 update requires pending signed-snapshot gate')
    WHERE NOT EXISTS(
      SELECT 1 FROM v202_barrier
      WHERE singleton=1 AND status='PENDING'
      AND pending_op='consume' AND pending_nonce=OLD.nonce
    ) OR OLD.state!='PENDING' OR NEW.state!='CONSUMED'
      OR OLD.receipt_signature IS NOT NULL OR NEW.receipt_signature IS NULL
      OR NEW.nonce IS NOT OLD.nonce
      OR NEW.registry_id IS NOT OLD.registry_id
      OR NEW.recipient_id IS NOT OLD.recipient_id
      OR NEW.incident_id IS NOT OLD.incident_id
      OR NEW.registry_head IS NOT OLD.registry_head
      OR NEW.proof_hash IS NOT OLD.proof_hash
      OR NEW.key_fingerprint IS NOT OLD.key_fingerprint
      OR NEW.proof_json IS NOT OLD.proof_json
      OR NEW.trust_json IS NOT OLD.trust_json
      OR NEW.key_pem IS NOT OLD.key_pem;
   END;
   CREATE TRIGGER v203_nonce_delete_denied
   BEFORE DELETE ON v200_challenges
   BEGIN SELECT RAISE(ABORT,'DENY: v203 nonce deletion forbidden'); END;`);
  assertInstalled(db);
  db.exec("COMMIT");
  return Object.freeze({verdict:"SQLITE_WRITER_BOUNDARY_INSTALLED_EVIDENCE_ONLY",
   triggerCount:TRIGGERS.length,authorization:"DENY"});
 }catch(e){db.exec("ROLLBACK");throw e;}
}
function auditWriterBoundary(gate,history,trust,pin){
 if(!(gate instanceof MandatorySnapshotGate))deny("requires v202 gate");
 // A missing trigger is a denial, but this catalog check is not an immutable
 // statement of trigger bytes or protection against privileged DDL changes.
 assertInstalled(gate.db);
 const state=gate.state();
 if(!state)deny("uninitialized writer gate");
 if(state.status==="READY")gate.checkReady(history,trust,pin);
 else if(state.status!=="PENDING")deny("unknown writer barrier state");
 return Object.freeze({verdict:"SQLITE_WRITER_BOUNDARY_PRESENT_EVIDENCE_ONLY",
  triggerCount:TRIGGERS.length,status:state.status,authorization:"DENY"});
}
module.exports={DOMAIN,TRIGGERS,installWriterBoundary,auditWriterBoundary};
