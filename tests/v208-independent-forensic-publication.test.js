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

const {DOMAIN:V205,checkpointGenesis:handoff205Genesis,
 checkpointPayload:handoff205Payload,checkpointDigest:handoff205Digest,
 verifyCheckpointChain:verify205Chain,verifyArchiveHandoff:verify205Handoff}=
 require("../security/v205-independent-forensic-archive-handoff");
function witness205(){
 const a=createKeys(),b=createKeys(),rogue=createKeys();
 const pins=[{id:"externalA",publicKeyPem:a.pem},{id:"externalB",publicKeyPem:b.pem}];
 function signed(sequence,archiveDigest,previousCheckpointDigest,auditTip,auditEntriesChecked,reportDigest){
  const record={domain:V205,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,auditTip,auditEntriesChecked,reportDigest};
  const bytes=handoff205Payload(record);
  const signatures=[{witnessId:"externalA",signature:sign(null,bytes,a.privateKey).toString("base64")},
   {witnessId:"externalB",signature:sign(null,bytes,b.privateKey).toString("base64")}];
  return {record,signatures};
 }
 return {a,b,rogue,pins,signed};
}
function signedArchive(t,withExtension=false){
 const {db,f,file,extend}=ready204(t),w=witness205();
 const first=db.append(evidence(f),db.head().digest);
 const cp1=w.signed(1,first.digest,handoff205Genesis(ARCHIVE_ID),
  f.tip,first.auditEntriesChecked,f.rDigest);
 const chain=[cp1];
 let last=first;
 if(withExtension){
  extend();
  last=db.append(evidence(f),first.digest);
  const cp2=w.signed(2,last.digest,handoff205Digest(cp1),
   f.tip,last.auditEntriesChecked,f.rDigest);
  chain.push(cp2);
 }
 const tip=handoff205Digest(chain.at(-1));
 function check(checkpointTip=tip,archiveHead=last.digest,checkpoints=chain){
  return verify205Handoff(file,ARCHIVE_ID,f.x.file,checkpoints,w.pins,
   checkpointTip,archiveHead);
 }
 return {db,f,file,w,first,last,chain,tip,check,extend};
}

const {DOMAIN:V206,rosterGenesis:roster206Genesis,transitionPayload:transition206Payload,
 transitionDigest:transition206Digest}=
 require("../security/v206-historical-forensic-checkpoint-witness");
const {verifyRotatedForensicArchive}=
 require("../security/v207-rotated-forensic-archive-reconciliation");
function rotated207(t,rotate=true){
 const {db,f,file,extend}=ready204(t);
 const oldA=createKeys(),oldB=createKeys(),newA=createKeys(),newB=createKeys(),rogue=createKeys();
 const initialPins=[{id:"oldA",publicKeyPem:oldA.pem},{id:"oldB",publicKeyPem:oldB.pem}];
 const nextPins=[{id:"newA",publicKeyPem:newA.pem},{id:"newB",publicKeyPem:newB.pem}];
 const initialTip=roster206Genesis(ARCHIVE_ID,initialPins);
 const transition={epoch:1,previousRosterDigest:initialTip,newWitnesses:nextPins,signatures:[]};
 const transitionBytes=transition206Payload(ARCHIVE_ID,1,initialTip,nextPins);
 for(const [id,key] of [["oldA",oldA],["oldB",oldB],["newA",newA],["newB",newB]]){
  transition.signatures.push({witnessId:id,signature:sign(null,transitionBytes,key.privateKey).toString("base64")});
 }
 const history={domain:V206,transitions:rotate?[transition]:[]};
 const rosterTip=rotate?transition206Digest(transition):initialTip;
 function makeCheckpoint(sequence,archiveDigest,previousCheckpointDigest,auditTip,
  auditEntriesChecked,reportDigest,epoch=0){
  const record={domain:V205,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,auditTip,auditEntriesChecked,reportDigest};
  const bytes=handoff205Payload(record);
  const keys=epoch===0?[["oldA",oldA],["oldB",oldB]]:[["newA",newA],["newB",newB]];
  const signatures=keys.map(([witnessId,key])=>({witnessId,
   signature:sign(null,bytes,key.privateKey).toString("base64")}));
  return {record,signatures};
 }
 const first=db.append(evidence(f),db.head().digest);
 const cp1=makeCheckpoint(1,first.digest,handoff205Genesis(ARCHIVE_ID),
  f.tip,first.auditEntriesChecked,f.rDigest,0);
 extend();
 const second=db.append(evidence(f),first.digest);
 const cp2=makeCheckpoint(2,second.digest,handoff205Digest(cp1),
  f.tip,second.auditEntriesChecked,f.rDigest,rotate?1:0);
 const handoffs=[{rosterEpoch:0,checkpoint:cp1},{rosterEpoch:rotate?1:0,checkpoint:cp2}];
 const checkpointTip=handoff205Digest(cp2);
 function check(tip=checkpointTip,head=second.digest,entries=handoffs,root=rosterTip){
  return verifyRotatedForensicArchive(file,ARCHIVE_ID,f.x.file,entries,
   history,initialPins,root,tip,head);
 }
 return {db,f,file,first,second,oldA,oldB,newA,newB,rogue,initialPins,nextPins,
  transition,history,rosterTip,initialTip,cp1,cp2,handoffs,checkpointTip,
  makeCheckpoint,check};
}

const {DOMAIN:V208,genesis:publicationGenesis208,reportDigest:report208Digest,
 publicationPayload:publication208Payload,signerPayload:publication208SignerPayload,
 publicationDigest:publication208Digest,verifyForensicPublications,
 detectForensicPublicationSplitView}=
 require("../security/v208-independent-forensic-publication");
function publication208Fixture(t,count=2){
 const x=rotated207(t),a=createKeys(),b=createKeys(),rogue=createKeys();
 const publisherPins=[{id:"publisherA",publicKeyPem:a.pem},
  {id:"publisherB",publicKeyPem:b.pem}];
 const report=x.check(),reportHash=report208Digest(report,ARCHIVE_ID);
 const entries=[];let prior=publicationGenesis208(ARCHIVE_ID);
 for(let sequence=1;sequence<=count;sequence++){
  const record={domain:V208,archiveId:ARCHIVE_ID,sequence,reportDigest:reportHash,
   archiveDigest:report.archiveDigest,checkpointDigest:report.checkpointDigest,
   rosterDigest:report.rosterDigest,auditEntriesChecked:report.finalAuditEntriesChecked,
   previousPublicationDigest:prior};
  const signatures=[{publisherId:"publisherA",signature:sign(null,
   publication208SignerPayload(record,"publisherA"),a.privateKey).toString("base64")},
   {publisherId:"publisherB",signature:sign(null,
   publication208SignerPayload(record,"publisherB"),b.privateKey).toString("base64")}];
  const entry={record,signatures};
  entries.push(entry);prior=publication208Digest(entry);
 }
 const tip=prior;
 function check(finalTip=tip,archiveHead=x.second.digest,publications=entries,
  witnessRosterTip=x.rosterTip){
  return verifyForensicPublications(x.file,ARCHIVE_ID,x.f.x.file,
   x.handoffs,x.history,x.initialPins,witnessRosterTip,x.checkpointTip,
   archiveHead,publications,publisherPins,finalTip);
 }
 return {x,a,b,rogue,publisherPins,entries,report,reportHash,tip,check};
}
test("v208 revalidates v207 archive and two signed historical publications",t=>{
 const f=publication208Fixture(t),r=f.check();
 assert.equal(r.verdict,"INDEPENDENT_FORENSIC_PUBLICATION_EVIDENCE_ONLY");
 assert.equal(r.publicationsChecked,2);assert.equal(r.signaturesChecked,4);
 assert.equal(r.reportDigest,f.reportHash);
});
test("v208 accepts a single externally anchored signed publication",t=>{
 const f=publication208Fixture(t,1);
 assert.equal(f.check().publicationsChecked,1);
});
test("v208 refuses truncated history against external publication anchor",t=>{
 const f=publication208Fixture(t);
 assert.throws(()=>f.check(f.tip,f.x.second.digest,[f.entries[0]]),
  /external publication terminal anchor mismatch/);
});
test("v208 refuses swapped publication entries",t=>{
 const f=publication208Fixture(t);f.entries.reverse();
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 refuses repeated publication sequence",t=>{
 const f=publication208Fixture(t);f.entries[1]=structuredClone(f.entries[0]);
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects forged independent publication witness signature",t=>{
 const f=publication208Fixture(t);
 const item=f.entries[1].signatures[1];
 item.signature=sign(null,publication208SignerPayload(f.entries[1].record,"publisherB"),
  f.rogue.privateKey).toString("base64");
 assert.throws(()=>f.check(),/independent publication receipt signature mismatch/);
});
test("v208 refuses one missing signed publication receipt",t=>{
 const f=publication208Fixture(t);f.entries[0].signatures.pop();
 assert.throws(()=>f.check(),/two independently signed publication receipts required/);
});
test("v208 rejects duplicate publisher identity",t=>{
 const f=publication208Fixture(t);
 f.entries[0].signatures[1].publisherId="publisherA";
 assert.throws(()=>f.check(),/duplicate publication signer/);
});
test("v208 refuses one Ed25519 key assigned to both independent publishers",t=>{
 const f=publication208Fixture(t);f.publisherPins[1].publicKeyPem=f.a.pem;
 assert.throws(()=>f.check(),/publication witness keys must be distinct/);
});
test("v208 refuses v206 retired checkpoint witness reused as publisher",t=>{
 const f=publication208Fixture(t);f.publisherPins[1].publicKeyPem=f.x.oldA.pem;
 assert.throws(()=>f.check(),/publication witness keys must be distinct/);
});
test("v208 refuses unknown publisher identity",t=>{
 const f=publication208Fixture(t);f.entries[0].signatures[0].publisherId="unknown";
 assert.throws(()=>f.check(),/untrusted or duplicate publication witness/);
});
test("v208 refuses changed report digest with otherwise authentic receipt bytes",t=>{
 const f=publication208Fixture(t);f.entries[0].record.reportDigest=Z;
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects changed v204 archive digest in attestation",t=>{
 const f=publication208Fixture(t);f.entries[0].record.archiveDigest=Z;
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects changed v206 roster endpoint",t=>{
 const f=publication208Fixture(t);f.entries[0].record.rosterDigest=Z;
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects changed checkpoint endpoint in attestation",t=>{
 const f=publication208Fixture(t);f.entries[0].record.checkpointDigest=Z;
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects wrong count of verified v203 audit entries",t=>{
 const f=publication208Fixture(t);f.entries[0].record.auditEntriesChecked=4;
 assert.throws(()=>f.check(),/forensic publication replay, mismatch or broken predecessor/);
});
test("v208 rejects wrong external publication tip",t=>{
 const f=publication208Fixture(t);assert.throws(()=>f.check(Z),
  /external publication terminal anchor mismatch/);
});
test("v208 refuses stale independently authenticated v204 archive head",t=>{
 const f=publication208Fixture(t);
 assert.throws(()=>f.check(f.tip,f.x.first.digest),
  /externally authenticated forensic archive head mismatch/);
});
test("v208 refuses tampered original v199 evidence before trusting attestations",t=>{
 const f=publication208Fixture(t);
 f.x.f.x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>f.check(),/recovered archive hash chain corrupted/);
});
test("v208 refuses erased v204 forensic audit snapshot",t=>{
 const f=publication208Fixture(t);
 f.x.db.db.prepare("DELETE FROM v204_snapshots WHERE sequence=1").run();
 assert.throws(()=>f.check(),/missing or surplus forensic snapshots/);
});
test("v208 rejects accessor injection without invoking supplied getter",t=>{
 const f=publication208Fixture(t);let calls=0;
 Object.defineProperty(f.entries[0].record,"sequence",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>f.check(),/publication accessor forbidden/);
 assert.equal(calls,0);
});
test("v208 refuses authorization claims in signed publication record",t=>{
 const f=publication208Fixture(t);f.entries[0].record.authorize="GO13";
 assert.throws(()=>f.check(),/invalid publication attestation shape/);
});

function publicationView(f){
 return {filename:f.x.file,archiveId:ARCHIVE_ID,recoveryFile:f.x.f.x.file,
  handoffs:f.x.handoffs,history:f.x.history,initialWitnessPins:f.x.initialPins,
  externalRosterTip:f.x.rosterTip,externalHandoffTip:f.x.checkpointTip,
  externalArchiveHead:f.x.second.digest,publications:f.entries,
  publisherPins:f.publisherPins,externalPublicationTip:f.tip};
}
test("v208 confirms consistent independently verified publication views",t=>{
 const f=publication208Fixture(t),r=detectForensicPublicationSplitView(
  publicationView(f),publicationView(f));
 assert.equal(r.verdict,"NO_FORENSIC_PUBLICATION_CONFLICT_ONLY");
});
test("v208 detects divergent independently authenticated forensic archive views",t=>{
 const left=publication208Fixture(t),right=publication208Fixture(t);
 const r=detectForensicPublicationSplitView(publicationView(left),publicationView(right));
 assert.equal(r.verdict,"FORENSIC_PUBLICATION_SPLIT_VIEW_DETECTED");
});
test("v208 rejects forged terminal anchors before split-view comparisons",t=>{
 const left=publication208Fixture(t),right=publication208Fixture(t);
 const b=publicationView(right);b.externalPublicationTip=Z;
 assert.throws(()=>detectForensicPublicationSplitView(publicationView(left),b),
  /external publication terminal anchor mismatch/);
});
