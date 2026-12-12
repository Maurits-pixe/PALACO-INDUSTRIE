"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis}=require("../security/v195-durable-transparency-archive");
const {DOMAIN:CP_DOMAIN,checkpointPayload,checkpointDigest,checkpointGenesis}=
 require("../security/v196-archive-checkpoint-recovery");
const {DOMAIN:RP_DOMAIN,genesisRoster,rotationPayload,rotationDigest,publicationPayload}=
 require("../security/v197-historical-recovery-publication");
const {publicationDigest,receiptGenesis,receiptPayload,receiptDigest,verifyRecoveryReceipts,
 detectRecoveryReceiptSplitView}=require("../security/v198-independent-recovery-receipts");
const ARCHIVE="palaco-v197",A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
const DOMAIN=RP_DOMAIN;
function createKeys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
 const keys={a:createKeys(),b:createKeys(),c:createKeys(),d:createKeys(),rogue:createKeys()};
 const initialPins=[{id:"a",publicKeyPem:keys.a.pem},{id:"b",publicKeyPem:keys.b.pem}];
 const nextPins=[{id:"c",publicKeyPem:keys.c.pem},{id:"d",publicKeyPem:keys.d.pem}];
 const initialTip=genesisRoster(ARCHIVE,initialPins);
 const history={domain:DOMAIN,transitions:[]};
 const rotation={epoch:1,previousRosterDigest:initialTip,newWitnesses:nextPins,signatures:[]};
 const rotationBody=rotationPayload(ARCHIVE,1,initialTip,nextPins);
 for(const id of ["a","b","c","d"]){
  rotation.signatures.push({witnessId:id,
   signature:sign(null,rotationBody,keys[id].privateKey).toString("base64")});
 }
 const rotationTip=rotationDigest(rotation);
 function rotate(){history.transitions.push(rotation);}
 function checkpoint(sequence,digest,previousCheckpointDigest,ids=["a","b"]){
  const record={domain:CP_DOMAIN,archiveId:ARCHIVE,sequence,archiveDigest:digest,
   previousCheckpointDigest};
  const bytes=checkpointPayload(record);
  return {record,signatures:ids.map(witnessId=>({witnessId,
   signature:sign(null,bytes,keys[witnessId].privateKey).toString("base64")}))};
 }
 function publication(cp,rosterEpoch,ids=rosterEpoch===0?["a","b"]:["c","d"]){
  const rosterDigest=rosterEpoch===0?initialTip:rotationTip;
  const bytes=publicationPayload(ARCHIVE,rosterEpoch,checkpointDigest(cp),rosterDigest);
  return {rosterEpoch,rosterDigest,checkpoint:cp,
   publisherSignatures:ids.map(witnessId=>({witnessId,
    signature:sign(null,bytes,keys[witnessId].privateKey).toString("base64")}))};
 }
 const cp0=checkpoint(0,genesis(ARCHIVE),checkpointGenesis(ARCHIVE));
 const cp1=checkpoint(1,A,checkpointDigest(cp0),["c","d"]);
 const p0=publication(cp0,0),p1=publication(cp1,1);
 function verify(publications=[p0,p1],tip=checkpointDigest(cp1),rosterTip=rotationTip){
  return verifyRecoveryPublications(publications,history,ARCHIVE,initialPins,rosterTip,tip);
 }
 return {keys,initialPins,nextPins,initialTip,history,rotation,rotationTip,rotate,
  checkpoint,publication,cp0,cp1,p0,p1,verify};
}

function handoff(f,publications=[f.p0,f.p1]){
 const r1=createKeys(),r2=createKeys();
 const recipients=[{id:"r1",key:r1},{id:"r2",key:r2}];
 const data=recipients.map(({id,key})=>{
  let previousDigest=receiptGenesis(ARCHIVE,id);
  const receipts=publications.map(p=>{
   const publicationHash=publicationDigest(p,ARCHIVE);
   const sequence=p.checkpoint.record.sequence;
   const signature=sign(null,receiptPayload(ARCHIVE,id,sequence,publicationHash,previousDigest),
    key.privateKey).toString("base64");
   const receipt={archiveId:ARCHIVE,recipientId:id,sequence,publicationDigest:publicationHash,
    previousDigest,signature};
   previousDigest=receiptDigest(receipt);
   return receipt;
  });
  return {id,publicKeyPem:key.pem,tip:previousDigest,receipts};
 });
 const bundle={publications,recipientLedgers:data.map(x=>({recipientId:x.id,receipts:x.receipts}))};
 const pins=data.map(x=>({id:x.id,publicKeyPem:x.publicKeyPem,trustedReceiptTip:x.tip}));
 function check(endpoint=checkpointDigest(publications.at(-1).checkpoint)){
  return verifyRecoveryReceipts(bundle,f.history,ARCHIVE,f.initialPins,f.rotationTip,endpoint,pins);
 }
 return {bundle,pins,r1,r2,check};
}
test("v198 validates two independently anchored recovery recipient ledgers",()=>{
 const f=setup();f.rotate();const h=handoff(f),r=h.check();
 assert.equal(r.verdict,"INDEPENDENT_RECOVERY_RECEIPTS_ONLY");
 assert.equal(r.publicationsChecked,2);assert.equal(r.receiptsChecked,4);
});
test("v198 refuses missing independent recipient ledger",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.bundle.recipientLedgers.pop();
 assert.throws(()=>h.check(),/two independently pinned recipients/);
});
test("v198 refuses incomplete receipt history",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.bundle.recipientLedgers[0].receipts.pop();
 assert.throws(()=>h.check(),/missing or surplus signed recovery receipts/);
});
test("v198 detects replayed receipt",()=>{
 const f=setup();f.rotate();const h=handoff(f);
 h.bundle.recipientLedgers[0].receipts[1]={...h.bundle.recipientLedgers[0].receipts[0]};
 assert.throws(()=>h.check(),/receipt replay, fork/);
});
test("v198 rejects switched receipt order",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.bundle.recipientLedgers[0].receipts.reverse();
 assert.throws(()=>h.check(),/receipt replay, fork/);
});
test("v198 rejects forged recipient signature",()=>{
 const f=setup();f.rotate();const h=handoff(f),r=h.bundle.recipientLedgers[1].receipts[1];
 r.signature=sign(null,receiptPayload(r.archiveId,r.recipientId,r.sequence,r.publicationDigest,r.previousDigest),
  f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>h.check(),/recipient signature mismatch/);
});
test("v198 rejects stale independently pinned recipient tip",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.pins[0].trustedReceiptTip=Z;
 assert.throws(()=>h.check(),/independent recipient end anchor mismatch/);
});
test("v198 rejects reused recipient key",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.pins[1].publicKeyPem=h.r1.pem;
 assert.throws(()=>h.check(),/recipient key not independent/);
});
test("v198 rejects recovery witness reused as recipient",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.pins[1].publicKeyPem=f.keys.c.pem;
 assert.throws(()=>h.check(),/recipient key not independent/);
});
test("v198 rejects retired recovery key reused as recipient",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.pins[1].publicKeyPem=f.keys.a.pem;
 assert.throws(()=>h.check(),/recipient key not independent/);
});
test("v198 rejects duplicate recipient ID",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.pins[1].id="r1";
 assert.throws(()=>h.check(),/invalid or duplicate recovery recipient/);
});
test("v198 rejects substituted recipient ledger ID",()=>{
 const f=setup();f.rotate();const h=handoff(f);h.bundle.recipientLedgers[0].recipientId="outsider";
 assert.throws(()=>h.check(),/untrusted or duplicate recipient ledger/);
});
test("v198 refuses changed signed publication digest in receipt",()=>{
 const f=setup();f.rotate();const h=handoff(f);
 h.bundle.recipientLedgers[0].receipts[1].publicationDigest=Z;
 assert.throws(()=>h.check(),/mismatched publication/);
});
test("v198 verifies historical recovery witness rotation before receipts",()=>{
 const f=setup();f.rotate();const h=handoff(f);f.history.transitions.pop();
 assert.throws(()=>h.check(),/external recovery roster anchor mismatch/);
});
test("v198 rejects wrong externally authenticated checkpoint tip",()=>{
 const f=setup();f.rotate();const h=handoff(f);
 assert.throws(()=>h.check(Z),/externally pinned published recovery checkpoint mismatch/);
});
test("v198 rejects extra untrusted receipt fields",()=>{
 const f=setup();f.rotate();const h=handoff(f);
 h.bundle.recipientLedgers[0].receipts[0].authorization="GO";
 assert.throws(()=>h.check(),/invalid recovery receipt evidence shape/);
});
test("v198 denies accessor before its contents are evaluated",()=>{
 const f=setup();f.rotate();const h=handoff(f);let called=0;
 Object.defineProperty(h.bundle.recipientLedgers[0].receipts[0],"signature",
  {enumerable:true,get(){called++;return "invalid";}});
 assert.throws(()=>h.check(),/recovery receipt accessor forbidden/);
 assert.equal(called,0);
});
test("v198 detects two separately signed and anchored conflicting recovery views",()=>{
 const f=setup();f.rotate();const left=handoff(f);
 const conflicting=f.checkpoint(1,B,checkpointDigest(f.cp0),["c","d"]);
 const p1Alt=f.publication(conflicting,1);
 const right=handoff(f,[f.p0,p1Alt]);
 const r=detectRecoveryReceiptSplitView(left.bundle,right.bundle,f.history,ARCHIVE,
  f.initialPins,f.rotationTip,checkpointDigest(f.cp1),checkpointDigest(conflicting),
  left.pins,right.pins);
 assert.equal(r.verdict,"RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED");
 assert.equal(r.divergentSequence,1);
});
test("v198 recognizes identical recovery publication view with distinct receipts",()=>{
 const f=setup();f.rotate();const a=handoff(f),b=handoff(f);
 const r=detectRecoveryReceiptSplitView(a.bundle,b.bundle,f.history,ARCHIVE,
  f.initialPins,f.rotationTip,checkpointDigest(f.cp1),checkpointDigest(f.cp1),a.pins,b.pins);
 assert.equal(r.verdict,"NO_RECOVERY_RECEIPT_CONFLICT_ONLY");
});
