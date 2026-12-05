"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions,attestTriggerDefinitions,makeWriterFacade}=
 require("../security/v204-pinned-writer-facade");
function setup(t){
 const q=buildV203();
 t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 // Out-of-band pin simulation: tests retain a known-good DDL hash separately
 // from the mutable SQLite catalog; production must provision one independently.
 const pin=fingerprint(readDefinitions(q.gate));
 return {...q,ddlPin:pin};
}
function facade(q){return makeWriterFacade(q.gate,q.ddlPin);}
function nextIssue(q){
 const expected={...q.context.expected,nonce:"new-v204"};
 return [q.context.proof,q.context.trust,q.context.pem,null,expected];
}
function signedReconcile(q,event,writer){
 q.add(q.db.snapshot(),event);
 return writer.reconcile(q.history,q.trust,q.pin);
}
test("v204 pins full SQL definitions rather than only three trigger names",t=>{
 const q=setup(t);
 assert.equal(attestTriggerDefinitions(q.gate,q.ddlPin).triggers,3);
 assert.equal(q.ddlPin.length,64);
});
test("v204 read-only facade inspection returns DENY",t=>{
 const q=setup(t),writer=facade(q);
 assert.equal(writer.inspect(q.history,q.trust,q.pin).authorization,"DENY");
});
test("v204 exposes no raw SQL or database handle through writer facade",t=>{
 const q=setup(t),writer=facade(q);
 assert.deepEqual(Object.keys(writer).sort(),["consume","inspect","issue","reconcile"]);
 assert.equal(writer.db,undefined);
 assert.ok(Object.isFrozen(writer));
});
test("v204 allows verified v202 consumption and signed reconciliation",t=>{
 const q=setup(t),writer=facade(q);
 const result=writer.consume(q.args,q.history,q.trust,q.pin);
 assert.equal(result.authorization,"DENY");
 assert.equal(q.gate.state().status,"PENDING");
 assert.equal(signedReconcile(q,result.eventId,writer).sequence,2);
});
test("v204 allows new issuance after successful signed reconciliation",t=>{
 const q=setup(t),writer=facade(q);
 const first=writer.consume(q.args,q.history,q.trust,q.pin);
 signedReconcile(q,first.eventId,writer);
 const issued=writer.issue(nextIssue(q),q.history,q.trust,q.pin);
 assert.equal(issued.authorization,"DENY");
 assert.equal(signedReconcile(q,issued.eventId,writer).sequence,3);
});
test("v204 denies a modified trigger body with unchanged trigger name",t=>{
 const q=setup(t);
 q.db.db.exec("DROP TRIGGER v203_nonce_delete_denied");
 q.db.db.exec(`CREATE TRIGGER v203_nonce_delete_denied
 BEFORE DELETE ON v200_challenges BEGIN SELECT 1; END;`);
 assert.equal(readDefinitions(q.gate).length,3);
 assert.throws(()=>attestTriggerDefinitions(q.gate,q.ddlPin),
  /trusted SQL trigger definition mismatch/);
});
test("v204 mismatch prevents writer-facade creation",t=>{
 const q=setup(t);
 assert.throws(()=>makeWriterFacade(q.gate,"0".repeat(64)),
  /trusted SQL trigger definition mismatch/);
});
test("v204 previously constructed writer also rejects a later trigger replacement",t=>{
 const q=setup(t),writer=facade(q);
 q.db.db.exec("DROP TRIGGER v203_nonce_delete_denied");
 q.db.db.exec(`CREATE TRIGGER v203_nonce_delete_denied
 BEFORE DELETE ON v200_challenges BEGIN SELECT 1; END;`);
 assert.throws(()=>writer.inspect(q.history,q.trust,q.pin),
  /trusted SQL trigger definition mismatch/);
});
test("v204 missing trigger prevents facade use",t=>{
 const q=setup(t),writer=facade(q);
 q.db.db.exec("DROP TRIGGER v203_nonce_delete_denied");
 assert.throws(()=>writer.consume(q.args,q.history,q.trust,q.pin),
  /missing or malformed trigger definitions/);
 assert.equal(q.gate.state().status,"READY");
});
test("v204 rejects operations outside the whitelist",t=>{
 const q=setup(t),writer=facade(q);
 assert.equal(writer.delete,undefined);
 assert.equal(writer.executeSql,undefined);
});
test("v204 cannot operate before signed snapshot baseline",t=>{
 const q=setup(t),writer=facade(q);
 q.db.db.prepare("DELETE FROM v202_barrier").run();
 assert.throws(()=>writer.inspect(q.history,q.trust,q.pin),/uninitialized writer gate/);
});
test("v204 stale nonce snapshot blocks pinned facade before mutation",t=>{
 const q=setup(t),writer=facade(q);
 // A privileged writer is still capable of changing the barrier or dropping
 // triggers; this test only verifies detection while they remain installed.
 q.db.db.prepare("UPDATE v202_barrier SET snapshot=? WHERE singleton=1")
   .run("0".repeat(64));
 assert.throws(()=>writer.consume(q.args,q.history,q.trust,q.pin),
  /attested predecessor snapshot mismatch|external nonce snapshot mismatch/);
});
test("v204 corrupted trust key policy denies writer reconciliation",t=>{
 const q=setup(t),writer=facade(q),result=writer.consume(q.args,q.history,q.trust,q.pin);
 q.add(q.db.snapshot(),result.eventId);
 q.trust.witnesses.push({id:"untrusted",publicKeyPem:q.trust.witnesses[0].publicKeyPem});
 assert.throws(()=>writer.reconcile(q.history,q.trust,q.pin),
  /duplicate public key|trusted witness policy mismatch/);
});
test("v204 persistent SQL trigger pin also verifies on reopened database",t=>{
 const q=setup(t);
 const {DurableNonceRegistry}=require("../security/v200-durable-recipient-nonce");
 const {MandatorySnapshotGate}=require("../security/v202-mandatory-snapshot-gate");
 const other=new DurableNonceRegistry(q.context.dbFile);
 try{
  const fresh=new MandatorySnapshotGate(other,"v201-test");
  assert.equal(attestTriggerDefinitions(fresh,q.ddlPin).authorization,"DENY");
 }finally{other.close();}
});
