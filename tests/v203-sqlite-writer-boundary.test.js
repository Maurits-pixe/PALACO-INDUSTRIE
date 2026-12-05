"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {DurableNonceRegistry}=require("../security/v200-durable-recipient-nonce");
const {MandatorySnapshotGate}=require("../security/v202-mandatory-snapshot-gate");
const {installWriterBoundary,auditWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {buildV203}=require("./fixtures/v203-context.cjs");
function setup(t){
 const q=buildV203();t.after(()=>q.close());
 const installed=installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 assert.equal(installed.authorization,"DENY");
 return q;
}
function nextIssueArgs(q,nonce="new-v203"){
 const expected={...q.context.expected,nonce};
 return [q.context.proof,q.context.trust,q.context.pem,null,expected];
}
function reconcile(q,event){
 q.add(q.db.snapshot(),event);
 return q.gate.reconcile(q.history,q.trust,q.pin);
}
test("v203 installs three persistent SQL triggers after signed baseline",t=>{
 const q=setup(t);
 assert.equal(auditWriterBoundary(q.gate,q.history,q.trust,q.pin).triggerCount,3);
});
test("v203 direct v200 consume is denied while barrier READY",t=>{
 const q=setup(t);
 assert.throws(()=>q.db.consume(...q.args),/v203 update requires pending signed-snapshot gate/);
 assert.equal(q.db.db.prepare("SELECT state FROM v200_challenges").get().state,"PENDING");
});
test("v203 direct v200 issue is denied while barrier READY",t=>{
 const q=setup(t),args=nextIssueArgs(q);
 assert.throws(()=>q.db.issue(args[0],args[1],args[2],args[4]),
  /v203 insert requires pending signed-snapshot gate/);
 assert.equal(q.db.db.prepare("SELECT count(*) AS n FROM v200_challenges").get().n,1);
});
test("v203 v202-authorized consume works and remains pending for attestation",t=>{
 const q=setup(t),res=q.gate.run("consume",q.args,q.history,q.trust,q.pin);
 assert.equal(res.authorization,"DENY");
 assert.equal(q.gate.state().status,"PENDING");
 assert.equal(q.db.db.prepare("SELECT state FROM v200_challenges").get().state,"CONSUMED");
 assert.equal(reconcile(q,res.eventId).authorization,"DENY");
 assert.equal(q.gate.state().status,"READY");
});
test("v203 v202-authorized new issue works after signed reconciliation",t=>{
 const q=setup(t);
 const first=q.gate.run("consume",q.args,q.history,q.trust,q.pin);
 reconcile(q,first.eventId);
 const args=nextIssueArgs(q);
 const next=q.gate.run("issue",args,q.history,q.trust,q.pin);
 assert.equal(q.db.db.prepare("SELECT count(*) AS n FROM v200_challenges").get().n,2);
 assert.equal(reconcile(q,next.eventId).sequence,3);
});
test("v203 SQL INSERT bypass without a pending operation is rejected",t=>{
 const q=setup(t);
 assert.throws(()=>q.db.db.prepare(`INSERT INTO v200_challenges
  SELECT 'forged',registry_id,recipient_id,incident_id,registry_head,
    proof_hash,key_fingerprint,proof_json,trust_json,key_pem,'PENDING',NULL
  FROM v200_challenges LIMIT 1`).run(),/v203 insert requires pending/);
});
test("v203 SQL UPDATE bypass without a pending operation is rejected",t=>{
 const q=setup(t);
 assert.throws(()=>q.db.db.prepare("UPDATE v200_challenges SET state='CONSUMED',receipt_signature='forged'").run(),
  /v203 update requires pending/);
});
test("v203 SQL DELETE is unconditionally rejected",t=>{
 const q=setup(t);
 assert.throws(()=>q.db.db.prepare("DELETE FROM v200_challenges").run(),/v203 nonce deletion forbidden/);
});
test("v203 attempt to mutate protected proof even under matching pending gate is rejected",t=>{
 const q=setup(t);
 const bad=[...q.args];bad[1]={...bad[1],signature:"!"};
 assert.throws(()=>q.gate.run("consume",bad,q.history,q.trust,q.pin),/signature encoding/);
 assert.equal(q.gate.state().status,"PENDING");
 assert.throws(()=>q.db.db.prepare("UPDATE v200_challenges SET proof_hash=?").run("0".repeat(64)),
   /v203 update requires pending/);
});
test("v203 a mismatched nonce cannot be inserted during pending issue",t=>{
 const q=setup(t);
 const badArgs=nextIssueArgs(q,"pending-issue");
 const result=q.gate.run("issue",badArgs,q.history,q.trust,q.pin);
 assert.equal(result.authorization,"DENY");
 assert.throws(()=>q.db.db.prepare(`INSERT INTO v200_challenges
  SELECT 'other-nonce',registry_id,recipient_id,incident_id,registry_head,
    proof_hash,key_fingerprint,proof_json,trust_json,key_pem,'PENDING',NULL
  FROM v200_challenges LIMIT 1`).run(),/v203 insert requires pending/);
});
test("v203 a mismatched nonce cannot be consumed during pending issue",t=>{
 const q=setup(t);
 const args=nextIssueArgs(q,"pending-issue");
 q.gate.run("issue",args,q.history,q.trust,q.pin);
 assert.throws(()=>q.db.consume(...q.args),/v203 update requires pending/);
});
test("v203 pending quarantine is enforced by fresh SQLite connection",t=>{
 const q=setup(t);
 const result=q.gate.run("consume",q.args,q.history,q.trust,q.pin);
 const other=new DurableNonceRegistry(q.context.dbFile);
 try{
  assert.throws(()=>other.db.prepare("DELETE FROM v200_challenges").run(),
    /v203 nonce deletion forbidden/);
  const reopenedGate=new MandatorySnapshotGate(other,"v201-test");
  assert.equal(reopenedGate.state().status,"PENDING");
  assert.equal(auditWriterBoundary(reopenedGate,q.history,q.trust,q.pin).status,"PENDING");
 }finally{other.close();}
 assert.equal(result.authorization,"DENY");
});
test("v203 installation refuses second installation and preserves existing boundary",t=>{
 const q=setup(t);
 assert.throws(()=>installWriterBoundary(q.gate,q.history,q.trust,q.pin),
  /writer boundary already exists/);
 assert.equal(auditWriterBoundary(q.gate,q.history,q.trust,q.pin).triggerCount,3);
});
test("v203 missing trigger is detected by catalog audit",t=>{
 const q=setup(t);
 q.db.db.exec("DROP TRIGGER v203_nonce_delete_denied");
 assert.throws(()=>auditWriterBoundary(q.gate,q.history,q.trust,q.pin),
  /required writer boundary triggers missing/);
});
test("v203 uninitialized v202 barrier cannot install SQLite triggers",t=>{
 const x=buildV203();t.after(()=>x.close());
 x.db.db.prepare("DELETE FROM v202_barrier").run();
 assert.throws(()=>installWriterBoundary(x.gate,x.history,x.trust,x.pin),
  /unresolved publication barrier/);
});
test("v203 signed external-state mismatch prevents installation",t=>{
 const x=buildV203();t.after(()=>x.close());
 x.db.consume(...x.args);
 assert.throws(()=>installWriterBoundary(x.gate,x.history,x.trust,x.pin),
  /external nonce snapshot mismatch/);
});
