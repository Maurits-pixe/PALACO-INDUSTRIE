"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {build}=require("./fixtures/v201-context.cjs");
const {DOMAIN:SNAP,genesis,attestationBytes,linkedDigest}=
 require("../security/v201-nonce-snapshot-succession");
const {MandatorySnapshotGate}=require("../security/v202-mandatory-snapshot-gate");
function make(t){
 const x=build();t.after(()=>x.close());
 const keys=[generateKeyPairSync("ed25519"),generateKeyPairSync("ed25519"),generateKeyPairSync("ed25519")];
 const trust={witnesses:keys.map((k,i)=>({id:"WIT"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const registerId="v201-test",history={domain:SNAP,registerId,entries:[]};
 const pin={registerId,genesisDigest:genesis(registerId),
  latest:{sequence:0,digest:genesis(registerId)}};
 function add(snapshot,eventId,signers=[0,1]){
  const e={domain:SNAP,registerId,sequence:history.entries.length+1,
   previous:pin.latest.digest,snapshot,eventId,signatures:[]};
  const payload=attestationBytes(e);
  e.signatures=signers.map(i=>({witnessId:"WIT"+i,
   signature:sign(null,payload,keys[i].privateKey).toString("base64")}));
  history.entries.push(e);pin.latest={sequence:history.entries.length,digest:linkedDigest(e)};
  return e;
 }
 add(x.db.snapshot(),"BASELINE");
 const gate=new MandatorySnapshotGate(x.db,registerId);
 const args=[x.context.proof,x.context.receipt,x.context.pem,x.context.trust,x.context.expected];
 return {x,keys,trust,history,pin,add,gate,args};
}
function initialized(t){
 const q=make(t);q.gate.initialize(q.history,q.trust,q.pin);return q;
}
function consumed(t){
 const q=initialized(t);
 const result=q.gate.run("consume",q.args,q.history,q.trust,q.pin);
 return {...q,event:result.eventId};
}
test("v202 requires a signed baseline before guarded operations",t=>{
 const q=make(t);
 assert.throws(()=>q.gate.run("consume",q.args,q.history,q.trust,q.pin),/unresolved publication barrier/);
});
test("v202 initializes only when v200 state matches attested baseline",t=>{
 const q=make(t);
 assert.equal(q.gate.initialize(q.history,q.trust,q.pin).authorization,"DENY");
 assert.equal(q.gate.state().status,"READY");
});
test("v202 baseline may not be initialized twice",t=>{
 const q=initialized(t);
 assert.throws(()=>q.gate.initialize(q.history,q.trust,q.pin),/already initialized/);
});
test("v202 guarded consumption persists pending state before reconciliation",t=>{
 const q=consumed(t);
 assert.equal(q.gate.state().status,"PENDING");
 assert.equal(q.x.db.db.prepare("SELECT state FROM v200_challenges").get().state,"CONSUMED");
 assert.throws(()=>q.gate.run("consume",q.args,q.history,q.trust,q.pin),
  /unresolved publication barrier/);
});
test("v202 two independently signed successor receipts reconcile exact nonce state",t=>{
 const q=consumed(t);
 q.add(q.x.db.snapshot(),q.event);
 const result=q.gate.reconcile(q.history,q.trust,q.pin);
 assert.equal(result.authorization,"DENY");
 assert.equal(q.gate.state().sequence,2);
 assert.equal(q.gate.state().status,"READY");
});
test("v202 cannot reconcile without an extra signed successor",t=>{
 const q=consumed(t);
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/exactly one transition/);
 assert.equal(q.gate.state().status,"PENDING");
});
test("v202 cannot skip a sequence with valid new signatures",t=>{
 const q=consumed(t);q.add(q.x.db.snapshot(),q.event);
 q.add(q.x.db.snapshot(),"unrelated");
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/exactly one transition/);
});
test("v202 mismatched signed event ID remains quarantined",t=>{
 const q=consumed(t);q.add(q.x.db.snapshot(),"WRONG-EVENT");
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/does not bind pending operation/);
 assert.equal(q.gate.state().status,"PENDING");
});
test("v202 old snapshot cannot reconcile a consumed nonce",t=>{
 const q=initialized(t),old=q.x.db.snapshot();
 const result=q.gate.run("consume",q.args,q.history,q.trust,q.pin);
 q.add(old,result.eventId);
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/does not bind pending operation/);
});
test("v202 one-signer publication is denied",t=>{
 const q=consumed(t);q.add(q.x.db.snapshot(),q.event,[0]);
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/two independent/);
});
test("v202 tampered snapshot witness signature is denied",t=>{
 const q=consumed(t);
 const e=q.add(q.x.db.snapshot(),q.event);e.signatures[0].signature="!";
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/signature encoding/);
});
test("v202 a substituted external latest anchor cannot unblock the gate",t=>{
 const q=consumed(t);q.add(q.x.db.snapshot(),q.event);
 q.pin.latest.digest="0".repeat(64);
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/external latest snapshot anchor mismatch/);
});
test("v202 external witness policy replacement is rejected",t=>{
 const q=consumed(t);q.add(q.x.db.snapshot(),q.event);
 q.trust.witnesses.push({id:"other",publicKeyPem:generateKeyPairSync("ed25519").publicKey.export({format:"pem",type:"spki"}).toString()});
 assert.throws(()=>q.gate.reconcile(q.history,q.trust,q.pin),/trusted witness policy mismatch/);
});
test("v202 pending status survives reopening a separate SQLite handle",t=>{
 const q=consumed(t);
 const {DurableNonceRegistry}=require("../security/v200-durable-recipient-nonce");
 const other=new DurableNonceRegistry(q.x.context.dbFile);
 try{
  const fresh=new MandatorySnapshotGate(other,"v201-test");
  assert.equal(fresh.state().status,"PENDING");
  assert.throws(()=>fresh.run("consume",q.args,q.history,q.trust,q.pin),/unresolved publication barrier/);
 }finally{other.close();}
});
test("v202 operation failure leaves durable quarantine, requires a signed unchanged-state attestation",t=>{
 const q=initialized(t),bad=[...q.args];
 bad[1]={...q.args[1],signature:"!"};
 assert.throws(()=>q.gate.run("consume",bad,q.history,q.trust,q.pin),/signature encoding/);
 assert.equal(q.gate.state().status,"PENDING");
 const event=q.gate.state().pendingEvent;
 q.add(q.x.db.snapshot(),event);
 assert.equal(q.gate.reconcile(q.history,q.trust,q.pin).authorization,"DENY");
 assert.equal(q.x.db.db.prepare("SELECT state FROM v200_challenges").get().state,"PENDING");
});
test("v202 direct v200 state mutation is detected before later guarded operation",t=>{
 const q=initialized(t);
 q.x.db.consume(...q.args);
 assert.throws(()=>q.gate.run("consume",q.args,q.history,q.trust,q.pin),
  /external nonce snapshot mismatch/);
});
test("v202 a completed attested consumption allows guarded issue then requires another attestation",t=>{
 const q=consumed(t);
 q.add(q.x.db.snapshot(),q.event);q.gate.reconcile(q.history,q.trust,q.pin);
 const next={...q.x.context.expected,nonce:"once-v202-next"};
 const args=[q.x.context.proof,q.x.context.trust,q.x.context.pem,null,next];
 const result=q.gate.run("issue",args,q.history,q.trust,q.pin);
 assert.equal(result.authorization,"DENY");
 assert.equal(q.gate.state().status,"PENDING");
 q.add(q.x.db.snapshot(),result.eventId);
 assert.equal(q.gate.reconcile(q.history,q.trust,q.pin).sequence,3);
 assert.equal(q.x.db.audit(q.x.db.snapshot()).challenges,2);
});
