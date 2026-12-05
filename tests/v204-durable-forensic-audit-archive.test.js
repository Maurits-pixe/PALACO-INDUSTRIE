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

const {genesis:durableGenesis,DurableForensicAuditArchive}=
 require("../security/v204-durable-forensic-audit-archive");
function evidence(f){
 return {archiveId:ARCHIVE_ID,recoveryFile:f.x.file,
  handoffs:f.x.handoffs,history:f.x.history,
  initialWitnessPins:f.x.w.initialPins,rosterTip:f.x.rosterTip,
  handoffTip:handoffDigest(f.x.cp2),archiveHead:f.x.second.digest,
  auditEntries:f.entries,auditorPins:f.auditorPins,auditTip:f.tip};
}
function ready204(t){
 const f=auditFixture(t);
 const file=path.join(path.dirname(f.x.file),"audit-v204.sqlite");
 const db=new DurableForensicAuditArchive(file,ARCHIVE_ID,f.x.file);
 t.after(()=>{try{db.close();}catch{}});
 db.bootstrap(durableGenesis(ARCHIVE_ID));
 function extend(){
  const previous=auditDigest(f.entries.at(-1)),sequence=f.entries.length+1;
  const record={domain:V203,archiveId:ARCHIVE_ID,sequence,
   reportDigest:f.rDigest,previousAuditDigest:previous};
  const receipts=[{auditorId:"independentA",signature:sign(null,
   auditReceiptPayload(record,"independentA"),f.a.privateKey).toString("base64")},
   {auditorId:"independentB",signature:sign(null,
   auditReceiptPayload(record,"independentB"),f.b.privateKey).toString("base64")}];
  const entry={record,receipts};
  f.entries.push(entry);f.tip=auditDigest(entry);
 }
 return {f,db,file,extend};
}
test("v204 bootstraps separately anchored durable audit receipt archive",t=>{
 const {db}=ready204(t);
 assert.equal(db.audit(db.head().digest).snapshotsChecked,0);
});
test("v204 atomically archives two signed auditor histories",t=>{
 const {db,f}=ready204(t);
 const result=db.append(evidence(f),db.head().digest);
 assert.equal(result.verdict,"DURABLE_FORENSIC_AUDIT_RECEIPTS_ONLY");
 assert.equal(db.audit(result.digest).auditorReceiptsChecked,4);
});
test("v204 reopens persisted audit snapshots and verifies v202 all over again",t=>{
 const {db,f,file}=ready204(t);
 const result=db.append(evidence(f),db.head().digest);
 const reopened=new DurableForensicAuditArchive(file,ARCHIVE_ID,f.x.file);
 try{assert.equal(reopened.audit(result.digest).auditEntriesChecked,2);}
 finally{reopened.close();}
});
test("v204 records strict extension of independently signed audit receipts",t=>{
 const {db,f,extend}=ready204(t),first=db.append(evidence(f),db.head().digest);
 extend();
 const second=db.append(evidence(f),first.digest);
 assert.equal(second.auditorReceiptsChecked,6);
 assert.equal(db.audit(second.digest).snapshotsChecked,2);
});
test("v204 rejects replaying unchanged audit receipt history",t=>{
 const {db,f}=ready204(t);
 db.append(evidence(f),db.head().digest);
 assert.throws(()=>db.append(evidence(f),db.head().digest),/nonextending historical audit receipts/);
});
test("v204 rejects stale outside archive predecessor",t=>{
 const {db,f,extend}=ready204(t),old=db.head().digest;
 db.append(evidence(f),old);extend();
 assert.throws(()=>db.append(evidence(f),old),/stale or unauthenticated/);
});
test("v204 rejects concurrent writer using old predecessor",t=>{
 const {db,f,file,extend}=ready204(t);
 const secondDb=new DurableForensicAuditArchive(file,ARCHIVE_ID,f.x.file);
 t.after(()=>secondDb.close());
 const original=db.head().digest;
 db.append(evidence(f),original);extend();
 assert.throws(()=>secondDb.append(evidence(f),original),/stale or unauthenticated/);
});
test("v204 rejects invalid receipt signature before mutation",t=>{
 const {db,f}=ready204(t);
 f.entries[0].receipts[1].signature=sign(null,
  auditReceiptPayload(f.entries[0].record,"independentB"),f.rogue.privateKey).toString("base64");
 assert.throws(()=>db.append(evidence(f),db.head().digest),/auditor receipt signature mismatch/);
 assert.equal(db.head().sequence,0);
});
test("v204 rejects missing historical audit receipt atomically",t=>{
 const {db,f}=ready204(t);
 f.entries[0].receipts.pop();
 assert.throws(()=>db.append(evidence(f),db.head().digest),/two forensic audit receipts required/);
 assert.equal(db.audit(db.head().digest).snapshotsChecked,0);
});
test("v204 rejects mismatched externally authenticated audit end anchor",t=>{
 const {db,f}=ready204(t);const e=evidence(f);e.auditTip=Z;
 assert.throws(()=>db.append(e,db.head().digest),/external forensic audit receipt tip mismatch/);
});
test("v204 detects changed persisted snapshot bytes",t=>{
 const {db,f}=ready204(t),r=db.append(evidence(f),db.head().digest);
 db.db.prepare("UPDATE v204_snapshots SET evidence_json='{}'").run();
 assert.throws(()=>db.audit(r.digest),/forensic receipt archive hash chain corrupted/);
});
test("v204 detects deleted historical audit snapshot",t=>{
 const {db,f}=ready204(t),r=db.append(evidence(f),db.head().digest);
 db.db.prepare("DELETE FROM v204_snapshots").run();
 assert.throws(()=>db.audit(r.digest),/missing or surplus signed forensic audit snapshots/);
});
test("v204 detects replaced archive predecessor digest",t=>{
 const {db,f}=ready204(t),r=db.append(evidence(f),db.head().digest);
 db.db.prepare("UPDATE v204_snapshots SET previous_digest=?").run(Z);
 assert.throws(()=>db.audit(r.digest),/forensic receipt archive hash chain corrupted/);
});
test("v204 refuses unauthorized external archive tip",t=>{
 const {db,f}=ready204(t);
 db.append(evidence(f),db.head().digest);
 assert.throws(()=>db.audit(Z),/independently authenticated forensic archive head mismatch/);
});
test("v204 refuses source evidence tampering on independent audit",t=>{
 const {db,f}=ready204(t),r=db.append(evidence(f),db.head().digest);
 f.x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>db.audit(r.digest),/recovered archive hash chain corrupted/);
});
test("v204 refuses changed original audit history in new snapshot",t=>{
 const {db,f,extend}=ready204(t),r=db.append(evidence(f),db.head().digest);
 extend();f.entries[0].receipts[0].signature="bad";
 assert.throws(()=>db.append(evidence(f),r.digest),/invalid audit receipt signature/);
 assert.equal(db.audit(r.digest).auditEntriesChecked,2);
});
test("v204 refuses missing new signed auditor receipt after extension",t=>{
 const {db,f,extend}=ready204(t),r=db.append(evidence(f),db.head().digest);
 extend();f.entries[2].receipts.pop();
 assert.throws(()=>db.append(evidence(f),r.digest),/two forensic audit receipts required/);
 assert.equal(db.head().sequence,1);
});
test("v204 rejects new audit archive whose underlying source is same database",t=>{
 const {f,file}=ready204(t);
 assert.throws(()=>new DurableForensicAuditArchive(file,ARCHIVE_ID,file),/source and audit archive must be separate/);
});
test("v204 refuses rebootstrap of existing signed forensic archive",t=>{
 const {db}=ready204(t);
 assert.throws(()=>db.bootstrap(durableGenesis(ARCHIVE_ID)),/already bootstrapped/);
});
