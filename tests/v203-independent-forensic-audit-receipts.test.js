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

const {DOMAIN:V201,rosterGenesis,transitionPayload,transitionDigest}=
 require("../security/v201-historical-archive-witness-handoffs");
const {verifyRotatedArchiveRecovery}=
 require("../security/v202-rotated-witness-forensic-recovery");
function rotatedWitnessFixture(){
 const old1=createKeys(),old2=createKeys(),new1=createKeys(),new2=createKeys(),rogue=createKeys();
 const initialPins=[{id:"old1",publicKeyPem:old1.pem},{id:"old2",publicKeyPem:old2.pem}];
 const newPins=[{id:"new1",publicKeyPem:new1.pem},{id:"new2",publicKeyPem:new2.pem}];
 const genesisTip=rosterGenesis(ARCHIVE_ID,initialPins);
 const transition={epoch:1,previousRosterDigest:genesisTip,newWitnesses:newPins,signatures:[]};
 const bytes=transitionPayload(ARCHIVE_ID,1,genesisTip,newPins);
 for(const [id,k] of [["old1",old1],["old2",old2],["new1",new1],["new2",new2]]){
  transition.signatures.push({witnessId:id,signature:sign(null,bytes,k.privateKey).toString("base64")});
 }
 const history={domain:V201,transitions:[transition]},rosterTip=transitionDigest(transition);
 function signCheckpoint(sequence,archiveDigest,previousCheckpointDigest,recoveryCheckpointTip,
  recipientHeads,epoch=0){
  const record={domain:V200,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,recoveryCheckpointTip,
   recipientHeads:recipientHeads.map(x=>({id:x.id,tip:x.tip}))};
  const b=handoffPayload(record);
  const keys=epoch===0?[["old1",old1],["old2",old2]]:[["new1",new1],["new2",new2]];
  return {record,signatures:keys.map(([witnessId,k])=>({witnessId,
   signature:sign(null,b,k.privateKey).toString("base64")}))};
 }
 return {initialPins,newPins,history,rosterTip,genesisTip,transition,
  old1,old2,new1,new2,rogue,signCheckpoint};
}
function fixture(t,withRotation=true){
 const {db,file}=ready(t),f=complete(),w=rotatedWitnessFixture();
 const first=db.append(f.evidence(),db.head().digest);
 const firstProof=verifyRecoveryReceipts(f.h.bundle,f.f.history,ARCHIVE_ID,
  f.f.initialPins,f.f.rotationTip,f.evidence().checkpointTip,f.h.pins);
 const cp1=w.signCheckpoint(1,first.digest,handoffGenesis(ARCHIVE_ID),
  f.evidence().checkpointTip,firstProof.recipientHeads);
 f.extend();
 const second=db.append(f.evidence(),first.digest);
 const secondProof=verifyRecoveryReceipts(f.h.bundle,f.f.history,ARCHIVE_ID,
  f.f.initialPins,f.f.rotationTip,f.evidence().checkpointTip,f.h.pins);
 const cp2=w.signCheckpoint(2,second.digest,handoffDigest(cp1),
  f.evidence().checkpointTip,secondProof.recipientHeads,withRotation?1:0);
 const handoffs=[{rosterEpoch:0,checkpoint:cp1},
  {rosterEpoch:withRotation?1:0,checkpoint:cp2}];
 const history=withRotation?w.history:{domain:V201,transitions:[]};
 const rosterTip=withRotation?w.rosterTip:w.genesisTip;
 function verify(tip=handoffDigest(cp2),head=second.digest,records=handoffs,
  trustedRosterTip=rosterTip){
  return verifyRotatedArchiveRecovery(file,ARCHIVE_ID,records,history,w.initialPins,
   trustedRosterTip,tip,head);
 }
 return {db,file,f,w,first,second,cp1,cp2,handoffs,history,rosterTip,verify};
}

const {DOMAIN:V203,reportDigest,auditGenesis,auditPayload,
 receiptPayload:auditReceiptPayload,auditDigest,verifyForensicAuditReceipts}=
 require("../security/v203-independent-forensic-audit-receipts");
function auditFixture(t,count=2){
 const x=fixture(t),a=createKeys(),b=createKeys(),rogue=createKeys();
 const auditorPins=[{id:"independentA",publicKeyPem:a.pem},
  {id:"independentB",publicKeyPem:b.pem}];
 const report=x.verify(),rDigest=reportDigest(report,ARCHIVE_ID);
 let previous=auditGenesis(ARCHIVE_ID);
 const entries=[];
 for(let sequence=1;sequence<=count;sequence++){
  const record={domain:V203,archiveId:ARCHIVE_ID,sequence,
   reportDigest:rDigest,previousAuditDigest:previous};
  const receipts=[{auditorId:"independentA",signature:sign(null,
   auditReceiptPayload(record,"independentA"),a.privateKey).toString("base64")},
   {auditorId:"independentB",signature:sign(null,
   auditReceiptPayload(record,"independentB"),b.privateKey).toString("base64")}];
  const entry={record,receipts};
  entries.push(entry);previous=auditDigest(entry);
 }
 const tip=previous;
 function check(externalTip=tip,archiveHead=x.second.digest,rows=entries,
  witnessRosterTip=x.rosterTip){
  return verifyForensicAuditReceipts(x.file,ARCHIVE_ID,x.handoffs,x.history,
   x.w.initialPins,witnessRosterTip,handoffDigest(x.cp2),archiveHead,
   rows,auditorPins,externalTip);
 }
 return {x,a,b,rogue,auditorPins,report,rDigest,entries,tip,check};
}
test("v203 recomputes v202 forensic verdict and verifies two independent audit receipts",t=>{
 const f=auditFixture(t);
 const r=f.check();
 assert.equal(r.verdict,"INDEPENDENT_FORENSIC_AUDIT_RECEIPTS_ONLY");
 assert.equal(r.auditEntriesChecked,2);assert.equal(r.auditorReceiptsChecked,4);
 assert.equal(r.reportDigest,f.rDigest);
});
test("v203 accepts one independently signed historical audit entry",t=>{
 const f=auditFixture(t,1);
 assert.equal(f.check().auditEntriesChecked,1);
});
test("v203 refuses truncated audit receipts against an externally anchored final tip",t=>{
 const f=auditFixture(t);
 assert.throws(()=>f.check(f.tip,f.x.second.digest,[f.entries[0]]),
  /external forensic audit receipt tip mismatch/);
});
test("v203 rejects a changed predecessor in audit history",t=>{
 const f=auditFixture(t);f.entries[1].record.previousAuditDigest=Z;
 assert.throws(()=>f.check(),/broken predecessor/);
});
test("v203 refuses swapped historical audit entries",t=>{
 const f=auditFixture(t);f.entries.reverse();
 assert.throws(()=>f.check(),/forensic audit replay/);
});
test("v203 refuses duplicated historical audit entry",t=>{
 const f=auditFixture(t);f.entries[1]=structuredClone(f.entries[0]);
 assert.throws(()=>f.check(),/forensic audit replay/);
});
test("v203 refuses mismatched report digest even with authentic original receipts",t=>{
 const f=auditFixture(t);f.entries[1].record.reportDigest=Z;
 assert.throws(()=>f.check(),/changed report/);
});
test("v203 rejects forged audit receipt signature",t=>{
 const f=auditFixture(t),record=f.entries[1].record;
 f.entries[1].receipts[1].signature=sign(null,
  auditReceiptPayload(record,"independentB"),f.rogue.privateKey).toString("base64");
 assert.throws(()=>f.check(),/forensic auditor receipt signature mismatch/);
});
test("v203 refuses one missing audit receipt",t=>{
 const f=auditFixture(t);f.entries[0].receipts.pop();
 assert.throws(()=>f.check(),/two forensic audit receipts required/);
});
test("v203 refuses duplicate audit receipt identity",t=>{
 const f=auditFixture(t);f.entries[0].receipts[1].auditorId="independentA";
 assert.throws(()=>f.check(),/duplicate forensic auditor receipt/);
});
test("v203 refuses the same Ed25519 key assigned to both auditors",t=>{
 const f=auditFixture(t);f.auditorPins[1].publicKeyPem=f.a.pem;
 assert.throws(()=>f.check(),/forensic auditor keys not independent/);
});
test("v203 prevents current or retired v201 witness from masquerading as auditor",t=>{
 const f=auditFixture(t);f.auditorPins[1].publicKeyPem=f.x.w.old1.pem;
 assert.throws(()=>f.check(),/forensic auditor keys not independent/);
});
test("v203 rejects untrusted auditor identity",t=>{
 const f=auditFixture(t);f.entries[0].receipts[0].auditorId="unauthorized";
 assert.throws(()=>f.check(),/untrusted or duplicate forensic auditor receipt/);
});
test("v203 rejects stale externally pinned v199 archive head before audit receipts",t=>{
 const f=auditFixture(t);
 assert.throws(()=>f.check(f.tip,f.x.first.digest),
  /externally authenticated recovered archive head mismatch/);
});
test("v203 rejects a tampered v199 record before trusting audit receipts",t=>{
 const f=auditFixture(t);
 f.x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>f.check(),/recovered archive hash chain corrupted/);
});
test("v203 rejects a broken historical witness roster before trusting audit receipts",t=>{
 const f=auditFixture(t);
 f.x.history.transitions[0].previousRosterDigest=Z;
 assert.throws(()=>f.check(),/historical witness roster rollback or fork/);
});
test("v203 rejects wrong externally authenticated forensic audit endpoint",t=>{
 const f=auditFixture(t);
 assert.throws(()=>f.check(Z),/external forensic audit receipt tip mismatch/);
});
test("v203 refuses accessor-based untrusted audit fields before invoking them",t=>{
 const f=auditFixture(t);let calls=0;
 Object.defineProperty(f.entries[0].record,"sequence",{enumerable:true,
  get(){calls++;return 1;}});
 assert.throws(()=>f.check(),/audit attestation accessor forbidden/);
 assert.equal(calls,0);
});
test("v203 rejects extra authorization properties in audit record",t=>{
 const f=auditFixture(t);f.entries[0].record.authorized=true;
 assert.throws(()=>f.check(),/invalid audit attestation shape/);
});
