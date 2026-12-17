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
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {genesis:archiveGenesis,DurableRecoveryReceiptArchive}=
 require("../security/v199-durable-recovery-receipt-archive");
const ARCHIVE_ID=ARCHIVE;
function ready(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v199-"));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,"recovery.sqlite");
 const db=new DurableRecoveryReceiptArchive(file,ARCHIVE_ID);
 t.after(()=>{try{db.close();}catch{}});
 db.bootstrap(archiveGenesis(ARCHIVE_ID));
 return {db,file};
}
function complete(){
 const f=setup();f.rotate();const h=handoff(f);
 function evidence(){
  return {bundle:h.bundle,history:f.history,archiveId:ARCHIVE,initialPins:f.initialPins,
   rosterTip:f.rotationTip,checkpointTip:checkpointDigest(h.bundle.publications.at(-1).checkpoint),
   recipients:h.pins};
 }
 function extend(){
  const previous=h.bundle.publications.at(-1).checkpoint;
  const cp=f.checkpoint(previous.record.sequence+1,B,checkpointDigest(previous),["c","d"]);
  const publication=f.publication(cp,1);
  const pd=publicationDigest(publication,ARCHIVE);
  for(const ledger of h.bundle.recipientLedgers){
   const key=ledger.recipientId==="r1"?h.r1:h.r2;
   const prev=receiptDigest(ledger.receipts.at(-1));
   const signature=sign(null,receiptPayload(ARCHIVE,ledger.recipientId,
    cp.record.sequence,pd,prev),key.privateKey).toString("base64");
   const receipt={archiveId:ARCHIVE,recipientId:ledger.recipientId,
    sequence:cp.record.sequence,publicationDigest:pd,previousDigest:prev,signature};
   ledger.receipts.push(receipt);
   h.pins.find(x=>x.id===ledger.recipientId).trustedReceiptTip=receiptDigest(receipt);
  }
  h.bundle.publications.push(publication);
 }
 return {f,h,evidence,extend};
}

const {DOMAIN:V200,checkpointGenesis:handoffGenesis,
 checkpointPayload:handoffPayload,checkpointDigest:handoffDigest,
 verifyCheckpointChain,verifyArchiveHandoff}=
 require("../security/v200-recovery-archive-checkpoint-handoff");
function witnessFixture(){
 const w1=createKeys(),w2=createKeys(),rogue=createKeys();
 const pins=[{id:"audit1",publicKeyPem:w1.pem},{id:"audit2",publicKeyPem:w2.pem}];
 function signed(sequence,archiveDigest,previousCheckpointDigest,receiptTip,recipientHeads){
  const record={domain:V200,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,recoveryCheckpointTip:receiptTip,
   recipientHeads:recipientHeads.map(x=>({id:x.id,tip:x.tip}))};
  const bytes=handoffPayload(record);
  const signatures=[{witnessId:"audit1",signature:sign(null,bytes,w1.privateKey).toString("base64")},
   {witnessId:"audit2",signature:sign(null,bytes,w2.privateKey).toString("base64")}];
  return {record,signatures};
 }
 return {w1,w2,rogue,pins,signed};
}
function recorded(t){
 const {db,file}=ready(t),f=complete(),w=witnessFixture();
 const saved=db.append(f.evidence(),db.head().digest);
 const recovery=f.evidence();
 const checked=verifyRecoveryReceipts(recovery.bundle,recovery.history,recovery.archiveId,
  recovery.initialPins,recovery.rosterTip,recovery.checkpointTip,recovery.recipients);
 const cp=w.signed(saved.sequence,saved.digest,handoffGenesis(ARCHIVE_ID),
  recovery.checkpointTip,checked.recipientHeads);
 function check(tip=handoffDigest(cp),externalHead=saved.digest,chain=[cp]){
  return verifyArchiveHandoff(file,ARCHIVE_ID,chain,w.pins,tip,externalHead);
 }
 return {db,file,f,w,saved,cp,check};
}
test("v200 verifies dual signed archive handoff and two receipt heads",t=>{
 const x=recorded(t),r=x.check();
 assert.equal(r.verdict,"EXTERNAL_DUAL_RECIPIENT_HANDOFF_ONLY");
 assert.equal(r.snapshotsChecked,1);
 assert.equal(r.finalRecipientHeads.length,2);
});
test("v200 independently verifies checkpoint sequence and external terminal anchor",t=>{
 const x=recorded(t),r=verifyCheckpointChain([x.cp],ARCHIVE_ID,x.w.pins,handoffDigest(x.cp));
 assert.equal(r.checkpointsChecked,1);
});
test("v200 detects an externally authenticated rollback head",t=>{
 const x=recorded(t);
 assert.throws(()=>x.check(handoffDigest(x.cp),archiveGenesis(ARCHIVE_ID)),/externally authenticated archive head mismatch/);
});
test("v200 denies substituted archive checkpoint digest",t=>{
 const x=recorded(t),fake=x.w.signed(1,Z,handoffGenesis(ARCHIVE_ID),
  x.cp.record.recoveryCheckpointTip,x.cp.record.recipientHeads);
 assert.throws(()=>x.check(handoffDigest(fake),x.saved.digest,[fake]),/mismatches persistent history/);
});
test("v200 refuses changed first recipient receipt head",t=>{
 const x=recorded(t),heads=x.cp.record.recipientHeads.map(h=>({...h}));
 heads[0].tip=Z;
 const fake=x.w.signed(1,x.saved.digest,handoffGenesis(ARCHIVE_ID),
  x.cp.record.recoveryCheckpointTip,heads);
 assert.throws(()=>x.check(handoffDigest(fake),x.saved.digest,[fake]),/recipient heads differ/);
});
test("v200 refuses changed second recipient receipt head",t=>{
 const x=recorded(t),heads=x.cp.record.recipientHeads.map(h=>({...h}));
 heads[1].tip=Z;
 const fake=x.w.signed(1,x.saved.digest,handoffGenesis(ARCHIVE_ID),
  x.cp.record.recoveryCheckpointTip,heads);
 assert.throws(()=>x.check(handoffDigest(fake),x.saved.digest,[fake]),/recipient heads differ/);
});
test("v200 refuses changed v197 recovery checkpoint tip",t=>{
 const x=recorded(t),fake=x.w.signed(1,x.saved.digest,handoffGenesis(ARCHIVE_ID),
  Z,x.cp.record.recipientHeads);
 assert.throws(()=>x.check(handoffDigest(fake),x.saved.digest,[fake]),/recipient heads differ/);
});
test("v200 rejects a forged independent checkpoint signature",t=>{
 const x=recorded(t),cp=structuredClone(x.cp);
 const bytes=handoffPayload(cp.record);
 cp.signatures[1].signature=sign(null,bytes,x.w.rogue.privateKey).toString("base64");
 assert.throws(()=>verifyCheckpointChain([cp],ARCHIVE_ID,x.w.pins,handoffDigest(cp)),/signature mismatch/);
});
test("v200 rejects the same Ed25519 key assigned to both witnesses",t=>{
 const x=recorded(t),pins=[x.w.pins[0],{id:"audit2",publicKeyPem:x.w.w1.pem}];
 assert.throws(()=>verifyCheckpointChain([x.cp],ARCHIVE_ID,pins,handoffDigest(x.cp)),/reused independent witness key/);
});
test("v200 rejects duplicated witness IDs",t=>{
 const x=recorded(t),pins=[x.w.pins[0],{id:"audit1",publicKeyPem:x.w.w2.pem}];
 assert.throws(()=>verifyCheckpointChain([x.cp],ARCHIVE_ID,pins,handoffDigest(x.cp)),/duplicate archive witness identity/);
});
test("v200 refuses bad predecessor checkpoint link",t=>{
 const x=recorded(t),bad=x.w.signed(1,x.saved.digest,Z,
  x.cp.record.recoveryCheckpointTip,x.cp.record.recipientHeads);
 assert.throws(()=>verifyCheckpointChain([bad],ARCHIVE_ID,x.w.pins,handoffDigest(bad)),/rollback or fork/);
});
test("v200 denies removed receipt archive snapshot",t=>{
 const x=recorded(t);
 x.db.db.prepare("DELETE FROM v199_snapshots WHERE sequence=1").run();
 assert.throws(()=>x.check(),/incomplete persisted archive snapshot history/);
});
test("v200 denies altered archive snapshot evidence",t=>{
 const x=recorded(t);
 x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/persisted recovery archive hash chain corrupted/);
});
test("v200 refuses missing local database without creating one",t=>{
 const x=recorded(t),missing=path.join(path.dirname(x.file),"missing.sqlite");
 assert.throws(()=>verifyArchiveHandoff(missing,ARCHIVE_ID,[x.cp],x.w.pins,
  handoffDigest(x.cp),x.saved.digest),/ENOENT/);
 assert.equal(fs.existsSync(missing),false);
});
test("v200 refuses unsigned genesis checkpoint pretending to carry recipient proof",t=>{
 const x=recorded(t);
 const fake=x.w.signed(0,archiveGenesis(ARCHIVE_ID),handoffGenesis(ARCHIVE_ID),
  x.cp.record.recoveryCheckpointTip,x.cp.record.recipientHeads);
 assert.throws(()=>x.check(handoffDigest(fake),x.saved.digest,[fake]),/genesis cannot claim unissued/);
});
test("v200 refuses noncanonical recipient head ordering",t=>{
 const x=recorded(t),bad=structuredClone(x.cp);
 bad.record.recipientHeads.reverse();
 assert.throws(()=>handoffDigest(bad),/noncanonical recipient order/);
});
test("v200 refuses accessor checkpoint fields without invocation",t=>{
 const x=recorded(t),bad=structuredClone(x.cp);let called=0;
 Object.defineProperty(bad.record,"sequence",{enumerable:true,get(){called++;return 1;}});
 assert.throws(()=>verifyCheckpointChain([bad],ARCHIVE_ID,x.w.pins,Z),/accessor forbidden/);
 assert.equal(called,0);
});
test("v200 refuses extra authority claims in signed checkpoint",t=>{
 const x=recorded(t),bad=structuredClone(x.cp);bad.record.GO13="APPROVE";
 assert.throws(()=>handoffDigest(bad),/invalid recovery handoff object/);
});
