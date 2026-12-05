"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis}=require("../security/v191-durable-incident-registry");
const {payload,checkpointHash,rootCheckpointDigest}=require("../security/v192-independent-checkpoint-witness");
const {DOMAIN:PD,genesisRosterDigest,publicationPayload}=require("../security/v193-historical-witness-publication");
const {DOMAIN,publicationDigest,receiptGenesis,receiptPayload,receiptHash,
 verifyTransparencyHandoff}=require("../security/v194-independent-transparency-receipts");
const ID="palaco-v194",A="a".repeat(64),Z="0".repeat(64);
function makeKey(){const x=generateKeyPairSync("ed25519");return {...x,pem:x.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
 const w1=makeKey(),w2=makeKey(),r1=makeKey(),r2=makeKey(),rogue=makeKey();
 const initialPins=[{id:"w1",publicKeyPem:w1.pem},{id:"w2",publicKeyPem:w2.pem}];
 const history={domain:PD,transitions:[]},rosterTip=genesisRosterDigest(ID,initialPins);
 function checkpoint(sequence,digest,prev){
  const record={domain:"PALACO-INDUSTRIE/v192/incident-checkpoint-witness/1",
   registryId:ID,sequence,registryDigest:digest,previousCheckpointDigest:prev};
  const bytes=payload(record);
  return {record,signatures:[{witnessId:"w1",signature:sign(null,bytes,w1.privateKey).toString("base64")},
   {witnessId:"w2",signature:sign(null,bytes,w2.privateKey).toString("base64")}]};
 }
 function publication(cp){
  const bytes=publicationPayload(0,checkpointHash(cp),ID,rosterTip);
  return {epoch:0,rosterDigest:rosterTip,checkpoint:cp,
   publisherSignatures:[{witnessId:"w1",signature:sign(null,bytes,w1.privateKey).toString("base64")},
    {witnessId:"w2",signature:sign(null,bytes,w2.privateKey).toString("base64")}]};
 }
 const cp0=checkpoint(0,genesis(ID),rootCheckpointDigest(ID));
 const cp1=checkpoint(1,A,checkpointHash(cp0));
 const publications=[publication(cp0),publication(cp1)];
 function ledgers(pubs=publications){
  return [{id:"r1",key:r1},{id:"r2",key:r2}].map(({id,key})=>{
   let prev=receiptGenesis(ID,id);
   const receipts=pubs.map(pub=>{
    const sequence=pub.checkpoint.record.sequence,publicationHash=publicationDigest(pub,ID);
    const signature=sign(null,receiptPayload(ID,id,sequence,publicationHash,prev),
     key.privateKey).toString("base64");
    const receipt={registryId:ID,receiverId:id,sequence,publicationHash,previousDigest:prev,signature};
    prev=receiptHash(receipt);return receipt;
   });
   return {id,publicKeyPem:key.pem,tip:prev,receipts};
  });
 }
 const data=ledgers();
 const bundle={publications,receiverLedgers:data.map(x=>({receiverId:x.id,receipts:x.receipts}))};
 const pins=data.map(x=>({id:x.id,publicKeyPem:x.publicKeyPem,trustedReceiptTip:x.tip}));
 function check(externalCheckpointTip=checkpointHash(cp1)){
  return verifyTransparencyHandoff(bundle,history,ID,initialPins,rosterTip,externalCheckpointTip,pins);
 }
 return {w1,w2,r1,r2,rogue,initialPins,history,rosterTip,bundle,pins,cp0,cp1,publication,check,ledgers};
}
test("v194 verifies two independently anchored receiver chains",()=>{
 const f=setup(),r=f.check();assert.equal(r.verdict,"INDEPENDENT_TRANSPARENCY_RECEIPTS_ONLY");
 assert.equal(r.publicationsChecked,2);assert.equal(r.receiptsChecked,4);
});
test("v194 detects receiver terminal anchor rollback",()=>{
 const f=setup();f.pins[0].trustedReceiptTip=Z;
 assert.throws(()=>f.check(),/terminal anchor mismatch/);
});
test("v194 rejects missing receiver",()=>{
 const f=setup();f.bundle.receiverLedgers.pop();
 assert.throws(()=>f.check(),/two independent pinned receivers/);
});
test("v194 rejects missing intermediate receipt",()=>{
 const f=setup();f.bundle.receiverLedgers[0].receipts.shift();
 assert.throws(()=>f.check(),/missing or surplus signed/);
});
test("v194 rejects replayed receipt",()=>{
 const f=setup();f.bundle.receiverLedgers[0].receipts[1]={...f.bundle.receiverLedgers[0].receipts[0]};
 assert.throws(()=>f.check(),/receipt replay, gap, fork/);
});
test("v194 rejects tampered receiver signature",()=>{
 const f=setup(),r=f.bundle.receiverLedgers[0].receipts[0];
 const bytes=receiptPayload(r.registryId,r.receiverId,r.sequence,r.publicationHash,r.previousDigest);
 r.signature=sign(null,bytes,f.rogue.privateKey).toString("base64");
 assert.throws(()=>f.check(),/receiver signature mismatch/);
});
test("v194 rejects duplicate receiver identity",()=>{
 const f=setup();f.pins[1].id="r1";
 assert.throws(()=>f.check(),/duplicate receiver identity/);
});
test("v194 rejects duplicate receiver public key",()=>{
 const f=setup();f.pins[1].publicKeyPem=f.r1.pem;
 assert.throws(()=>f.check(),/receiver key not independent/);
});
test("v194 rejects checkpoint witness reused as receiver",()=>{
 const f=setup();f.pins[0].publicKeyPem=f.w1.pem;
 assert.throws(()=>f.check(),/receiver key not independent/);
});
test("v194 rejects receiver substitution",()=>{
 const f=setup();f.bundle.receiverLedgers[0].receiverId="outsider";
 assert.throws(()=>f.check(),/untrusted or duplicate receiver ledger/);
});
test("v194 rejects altered publication hash in receipt",()=>{
 const f=setup();f.bundle.receiverLedgers[0].receipts[1].publicationHash=Z;
 assert.throws(()=>f.check(),/mismatched publication/);
});
test("v194 rejects changed publisher evidence",()=>{
 const f=setup();f.bundle.publications[1].publisherSignatures[0].signature=
  sign(null,publicationPayload(0,checkpointHash(f.cp1),ID,f.rosterTip),f.rogue.privateKey).toString("base64");
 assert.throws(()=>f.check(),/publication signature mismatch/);
});
test("v194 rejects externally wrong checkpoint tip",()=>{
 const f=setup();assert.throws(()=>f.check(Z),/external checkpoint publication tip mismatch/);
});
test("v194 rejects receiver history fork",()=>{
 const f=setup();f.bundle.receiverLedgers[1].receipts[1].previousDigest=Z;
 assert.throws(()=>f.check(),/receipt replay, gap, fork/);
});
test("v194 rejects extra properties",()=>{
 const f=setup();f.bundle.receiverLedgers[0].unauthorized=true;
 assert.throws(()=>f.check(),/invalid receipt evidence shape/);
});
test("v194 refuses accessor without evaluating",()=>{
 const f=setup();let calls=0;
 Object.defineProperty(f.bundle.receiverLedgers[0].receipts[0],"signature",
  {enumerable:true,get(){calls++;return "invalid";}});
 assert.throws(()=>f.check(),/receipt accessor forbidden/);
 assert.equal(calls,0);
});
test("v194 detects an untrusted signed revision in publication history",()=>{
 const f=setup(),bad=f.publication(f.cp1);
 f.bundle.publications[1]=bad;
 assert.throws(()=>f.check(),/mismatched publication/);
});
