"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {ReviewArchive,headBytes}=require("../security/v208-adjudication-archive");
const {DOMAIN,receiptBytes,verifyReceipt,WitnessPublicationRegistry}=
 require("../security/v209-witness-publication");
let counter=0;
function setup(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),brokerKey=generateKeyPairSync("ed25519");
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:brokerKey.privateKey.export({format:"pem",type:"pkcs8"}).toString()};
 const broker=new RecoveryBroker(config);t.after(()=>broker.close());
 const archive=new ReviewArchive(broker,"v201-test"),registry=new WitnessPublicationRegistry(archive);
 const witnessKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:witnessKeys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const reviewerTrust={reviewers:Array.from({length:2},(_,i)=>({id:"R"+i,
  publicKeyPem:generateKeyPairSync("ed25519").publicKey.export({format:"pem",type:"spki"}).toString()}))};
 function packet(witness,head=archive.head(),publicationId="pub-"+(++counter)){
  const receipt={domain:DOMAIN,registerId:head.registerId,witnessId:"W"+witness,
   sequence:head.sequence,digest:head.digest,publicationId};
  return {receipt,signature:sign(null,receiptBytes(receipt),witnessKeys[witness].privateKey).toString("base64")};
 }
 function signHead(head=archive.head(),indices=[0,1]){
  return indices.map(i=>({witnessId:"W"+i,
   signature:sign(null,headBytes(head),witnessKeys[i].privateKey).toString("base64")}));
 }
 function reconcile(head=archive.head(),signatures=signHead(head)){
  return registry.reconcile(head,signatures,trust,reviewerTrust,trust);
 }
 return {q,broker,archive,registry,trust,witnessKeys,packet,signHead,reconcile,reviewerTrust};
}
test("v209 accepts independently signed offline witness publication",t=>{
 const x=setup(t);
 assert.equal(x.registry.receive(x.packet(0),x.trust).authorization,"DENY");
 assert.equal(x.registry.state().publications,1);
});
test("v209 refuses reconciliation with only one witness publication",t=>{
 const x=setup(t);x.registry.receive(x.packet(0),x.trust);
 assert.throws(()=>x.reconcile(),/two independently published matching heads required/);
});
test("v209 requires two distinct matching signed receipts plus v208 signed head",t=>{
 const x=setup(t);x.registry.receive(x.packet(0),x.trust);
 x.registry.receive(x.packet(1),x.trust);
 assert.equal(x.reconcile().witnesses,2);
});
test("v209 third independent matching witness remains valid",t=>{
 const x=setup(t);for(let i=0;i<3;i++)x.registry.receive(x.packet(i),x.trust);
 assert.equal(x.reconcile().witnesses,3);
});
test("v209 rejects a witness packet with forged signature",t=>{
 const x=setup(t),p=x.packet(0);
 p.signature=x.packet(1).signature;
 assert.throws(()=>x.registry.receive(p,x.trust),/publication signature mismatch/);
 assert.equal(x.registry.state().publications,0);
});
test("v209 rejects a modified publication digest after signing",t=>{
 const x=setup(t),p=x.packet(0);p.receipt.digest="0".repeat(64);
 assert.throws(()=>x.registry.receive(p,x.trust),/publication signature mismatch/);
});
test("v209 rejects unknown witness identity with valid wrong key",t=>{
 const x=setup(t),p=x.packet(0);p.receipt.witnessId="UNKNOWN";
 assert.throws(()=>x.registry.receive(p,x.trust),/untrusted publication witness/);
});
test("v209 rejects duplicate publication identifier across witnesses",t=>{
 const x=setup(t),same="same-event";
 x.registry.receive(x.packet(0,x.archive.head(),same),x.trust);
 assert.throws(()=>x.registry.receive(x.packet(1,x.archive.head(),same),x.trust),
  /publication ID already used/);
});
test("v209 duplicate same witness same head is rejected without quarantine",t=>{
 const x=setup(t);x.registry.receive(x.packet(0),x.trust);
 assert.throws(()=>x.registry.receive(x.packet(0),x.trust),/duplicate witness publication/);
 assert.equal(x.registry.state().status,"HOLD");
});
test("v209 conflicting same-sequence independent witnesses enter permanent quarantine",t=>{
 const x=setup(t),head=x.archive.head();x.registry.receive(x.packet(0,head),x.trust);
 const different={...head,digest:"0".repeat(64)};
 const result=x.registry.receive(x.packet(1,different),x.trust);
 assert.equal(result.verdict,"SIGNED_SPLIT_VIEW_QUARANTINED");
 assert.equal(result.reason,"SPLIT_VIEW_SAME_SEQUENCE");
 assert.equal(x.registry.state().status,"QUARANTINED");
});
test("v209 same witness double-signing divergent digest is isolated",t=>{
 const x=setup(t),head=x.archive.head();x.registry.receive(x.packet(0,head),x.trust);
 const changed={...head,digest:"1".repeat(64)};
 assert.equal(x.registry.receive(x.packet(0,changed),x.trust).reason,"WITNESS_EQUIVOCATION");
});
test("v209 lower signed sequence after newer publication is quarantined",t=>{
 const x=setup(t),head=x.archive.head();
 const later={...head,sequence:2,digest:"2".repeat(64)};
 x.registry.receive(x.packet(0,later),x.trust);
 assert.equal(x.registry.receive(x.packet(0,head),x.trust).reason,"WITNESS_ROLLBACK");
});
test("v209 conflict quarantine blocks subsequent authentic publications",t=>{
 const x=setup(t),head=x.archive.head();
 x.registry.receive(x.packet(0,head),x.trust);
 x.registry.receive(x.packet(1,{...head,digest:"0".repeat(64)}),x.trust);
 assert.throws(()=>x.registry.receive(x.packet(2),x.trust),/quarantine persists/);
 assert.throws(()=>x.reconcile(),/quarantine persists/);
});
test("v209 split-view quarantine survives new SQLite facade instance",t=>{
 const x=setup(t),head=x.archive.head();
 x.registry.receive(x.packet(0,head),x.trust);
 x.registry.receive(x.packet(1,{...head,digest:"0".repeat(64)}),x.trust);
 const second=new WitnessPublicationRegistry(new ReviewArchive(x.broker,"v201-test"));
 assert.equal(second.state().status,"QUARANTINED");
});
test("v209 retained witness receipt tampering fails independent reconciliation",t=>{
 const x=setup(t);
 x.registry.receive(x.packet(0),x.trust);x.registry.receive(x.packet(1),x.trust);
 x.broker.db.prepare("UPDATE v209_publications SET signature='!' WHERE witness_id='W0'").run();
 assert.throws(()=>x.reconcile(),/publication signature encoding/);
});
test("v209 replaced retained witness head fails reconciliation",t=>{
 const x=setup(t);
 x.registry.receive(x.packet(0),x.trust);x.registry.receive(x.packet(1),x.trust);
 x.broker.db.prepare("UPDATE v209_publications SET digest=? WHERE witness_id='W0'").run("0".repeat(64));
 assert.throws(()=>x.reconcile(),/persisted publication evidence mutated/);
});
test("v209 signed v208 head is still mandatory despite matching publication receipts",t=>{
 const x=setup(t);
 x.registry.receive(x.packet(0),x.trust);x.registry.receive(x.packet(1),x.trust);
 assert.throws(()=>x.reconcile(x.archive.head(),[x.signHead()[0]]),/two independent archive witnesses/);
});
test("v209 old signed archive head cannot replace current local head",t=>{
 const x=setup(t);
 x.registry.receive(x.packet(0),x.trust);x.registry.receive(x.packet(1),x.trust);
 const old=x.archive.head();
 assert.throws(()=>x.reconcile({...old,digest:"0".repeat(64)},x.signHead(old)),
  /external latest archive anchor mismatch/);
});
