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

const {genesis:publication209Genesis,DurableForensicPublicationArchive}=
 require("../security/v209-durable-forensic-publication-archive");
function evidence209(f){
 return {archiveId:ARCHIVE_ID,forensicFile:f.x.file,recoveryFile:f.x.f.x.file,
  handoffs:f.x.handoffs,history:f.x.history,initialWitnessPins:f.x.initialPins,
  rosterTip:f.x.rosterTip,handoffTip:f.x.checkpointTip,
  archiveHead:f.x.second.digest,publications:f.entries,publisherPins:f.publisherPins,
  publicationTip:f.tip};
}
function ready209(t){
 const f=publication208Fixture(t);
 const file=path.join(path.dirname(f.x.file),"publication-v209.sqlite");
 const db=new DurableForensicPublicationArchive(file,ARCHIVE_ID,f.x.file,f.x.f.x.file);
 t.after(()=>{try{db.close();}catch{}});
 db.bootstrap(publication209Genesis(ARCHIVE_ID));
 function extend(){
  const previous=publication208Digest(f.entries.at(-1)),sequence=f.entries.length+1;
  const record={domain:V208,archiveId:ARCHIVE_ID,sequence,reportDigest:f.reportHash,
   archiveDigest:f.report.archiveDigest,checkpointDigest:f.report.checkpointDigest,
   rosterDigest:f.report.rosterDigest,auditEntriesChecked:f.report.finalAuditEntriesChecked,
   previousPublicationDigest:previous};
  const signatures=[{publisherId:"publisherA",signature:sign(null,
   publication208SignerPayload(record,"publisherA"),f.a.privateKey).toString("base64")},
   {publisherId:"publisherB",signature:sign(null,
   publication208SignerPayload(record,"publisherB"),f.b.privateKey).toString("base64")}];
  const entry={record,signatures};
  f.entries.push(entry);f.tip=publication208Digest(entry);
 }
 return {f,db,file,extend};
}

const {DOMAIN:V210,checkpointGenesis:handoff210Genesis,
 checkpointPayload:handoff210Payload,checkpointDigest:handoff210Digest,
 verifyCheckpointChain:verify210Chain,verifyArchiveHandoff:verify210Handoff}=
 require("../security/v210-independent-forensic-publication-archive-handoff");
function witness210(){
 const a=createKeys(),b=createKeys(),rogue=createKeys();
 const pins=[{id:"externalA",publicKeyPem:a.pem},
  {id:"externalB",publicKeyPem:b.pem}];
 function signed(sequence,archiveDigest,previousCheckpointDigest,publicationTip,
  publicationsChecked,reportDigest,forensicArchiveDigest){
  const record={domain:V210,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,publicationTip,publicationsChecked,
   reportDigest,forensicArchiveDigest};
  const bytes=handoff210Payload(record);
  const signatures=[{witnessId:"externalA",signature:sign(null,bytes,a.privateKey).toString("base64")},
   {witnessId:"externalB",signature:sign(null,bytes,b.privateKey).toString("base64")}];
  return {record,signatures};
 }
 return {a,b,rogue,pins,signed};
}
function signed210(t,extended=true){
 const {db,f,file,extend}=ready209(t),w=witness210();
 const first=db.append(evidence209(f),db.head().digest);
 const cp1=w.signed(1,first.digest,handoff210Genesis(ARCHIVE_ID),f.tip,
  first.publicationsChecked,f.reportHash,f.report.archiveDigest);
 let last=first;
 const chain=[cp1];
 if(extended){
  extend();
  last=db.append(evidence209(f),first.digest);
  const cp2=w.signed(2,last.digest,handoff210Digest(cp1),f.tip,
   last.publicationsChecked,f.reportHash,f.report.archiveDigest);
  chain.push(cp2);
 }
 const tip=handoff210Digest(chain.at(-1));
 function check(checkpointTip=tip,archiveHead=last.digest,checkpoints=chain){
  return verify210Handoff(file,ARCHIVE_ID,f.x.file,f.x.f.x.file,
   checkpoints,w.pins,checkpointTip,archiveHead);
 }
 return {db,f,file,w,first,last,chain,tip,check};
}

const {DOMAIN:V211,rosterGenesis:roster211Genesis,
 transitionPayload:transition211Payload,transitionDigest:transition211Digest}=
 require("../security/v211-historical-publication-checkpoint-witness");
const {verifyRotatedPublicationArchive}=
 require("../security/v212-rotated-publication-archive-reconciliation");
function rotated212(t,rotate=true){
 const {db,f,file,extend}=ready209(t);
 const oldA=createKeys(),oldB=createKeys(),newA=createKeys(),newB=createKeys(),rogue=createKeys();
 const initialPins=[{id:"oldA",publicKeyPem:oldA.pem},{id:"oldB",publicKeyPem:oldB.pem}];
 const nextPins=[{id:"newA",publicKeyPem:newA.pem},{id:"newB",publicKeyPem:newB.pem}];
 const initialTip=roster211Genesis(ARCHIVE_ID,initialPins);
 const transition={epoch:1,previousRosterDigest:initialTip,newWitnesses:nextPins,signatures:[]};
 const transitionBytes=transition211Payload(ARCHIVE_ID,1,initialTip,nextPins);
 for(const [id,key] of [["oldA",oldA],["oldB",oldB],["newA",newA],["newB",newB]]){
  transition.signatures.push({witnessId:id,signature:sign(null,transitionBytes,key.privateKey).toString("base64")});
 }
 const history={domain:V211,transitions:rotate?[transition]:[]};
 const rosterTip=rotate?transition211Digest(transition):initialTip;
 function makeCheckpoint(sequence,archiveDigest,previousCheckpointDigest,publicationTip,
  publicationsChecked,reportDigest,forensicArchiveDigest,epoch=0){
  const record={domain:V210,archiveId:ARCHIVE_ID,sequence,archiveDigest,
   previousCheckpointDigest,publicationTip,publicationsChecked,
   reportDigest,forensicArchiveDigest};
  const bytes=handoff210Payload(record);
  const keys=epoch===0?[["oldA",oldA],["oldB",oldB]]:[["newA",newA],["newB",newB]];
  const signatures=keys.map(([witnessId,key])=>({witnessId,
   signature:sign(null,bytes,key.privateKey).toString("base64")}));
  return {record,signatures};
 }
 const first=db.append(evidence209(f),db.head().digest);
 const cp1=makeCheckpoint(1,first.digest,handoff210Genesis(ARCHIVE_ID),f.tip,
  first.publicationsChecked,f.reportHash,f.report.archiveDigest);
 extend();
 const second=db.append(evidence209(f),first.digest);
 const cp2=makeCheckpoint(2,second.digest,handoff210Digest(cp1),f.tip,
  second.publicationsChecked,f.reportHash,f.report.archiveDigest,rotate?1:0);
 const handoffs=[{rosterEpoch:0,checkpoint:cp1},{rosterEpoch:rotate?1:0,checkpoint:cp2}];
 const checkpointTip=handoff210Digest(cp2);
 function check(tip=checkpointTip,head=second.digest,entries=handoffs,root=rosterTip){
  return verifyRotatedPublicationArchive(file,ARCHIVE_ID,f.x.file,f.x.f.x.file,
   entries,history,initialPins,root,tip,head);
 }
 return {db,f,file,first,second,oldA,oldB,newA,newB,rogue,initialPins,nextPins,
  transition,history,rosterTip,initialTip,cp1,cp2,handoffs,checkpointTip,
  makeCheckpoint,check};
}
test("v212 reconciles every v209 snapshot across independent witness rotation",t=>{
 const x=rotated212(t),r=x.check();
 assert.equal(r.verdict,"ROTATED_PUBLICATION_ARCHIVE_MATCH_ONLY");
 assert.equal(r.snapshotsChecked,2);assert.equal(r.checkpointsChecked,2);
 assert.equal(r.publicationsChecked,3);assert.equal(r.rosterDigest,x.rosterTip);
});
test("v212 supports a static witness pair without rotation",t=>{
 const x=rotated212(t,false);
 assert.equal(x.check().snapshotsChecked,2);
});
test("v212 refuses missing signed terminal publication archive checkpoint",t=>{
 const x=rotated212(t);
 assert.throws(()=>x.check(handoff210Digest(x.cp1),x.second.digest,[x.handoffs[0]]),
  /missing signed terminal forensic publication checkpoint/);
});
test("v212 rejects stale independently anchored v209 archive head",t=>{
 const x=rotated212(t);
 assert.throws(()=>x.check(x.checkpointTip,x.first.digest),
  /externally authenticated publication archive head mismatch/);
});
test("v212 rejects stale external historical witness roster anchor",t=>{
 const x=rotated212(t);
 assert.throws(()=>x.check(x.checkpointTip,x.second.digest,x.handoffs,x.initialTip),
  /external witness roster anchor mismatch/);
});
test("v212 refuses truncated signed succession history",t=>{
 const x=rotated212(t);x.history.transitions.pop();
 assert.throws(()=>x.check(),/external witness roster anchor mismatch/);
});
test("v212 rejects forged outgoing witness succession endorsement",t=>{
 const x=rotated212(t);
 const bytes=transition211Payload(ARCHIVE_ID,1,x.initialTip,x.nextPins);
 x.transition.signatures[0].signature=sign(null,bytes,x.rogue.privateKey).toString("base64");
 assert.throws(()=>x.check(),/historical witness transition signature mismatch/);
});
test("v212 refuses retired signer for the rotated second checkpoint",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,handoff210Digest(x.cp1),
  x.f.tip,3,x.f.reportHash,x.f.report.archiveDigest,0);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /retired or untrusted checkpoint witness/);
});
test("v212 rejects forged terminal v208 publication receipt head",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,handoff210Digest(x.cp1),
  Z,3,x.f.reportHash,x.f.report.archiveDigest,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /signed publication checkpoint contradicts historical archive evidence/);
});
test("v212 rejects signed publication count substituted",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,handoff210Digest(x.cp1),
  x.f.tip,4,x.f.reportHash,x.f.report.archiveDigest,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /signed publication checkpoint contradicts historical archive evidence/);
});
test("v212 rejects signed v207 forensic report substitution",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,handoff210Digest(x.cp1),
  x.f.tip,3,Z,x.f.report.archiveDigest,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /signed publication checkpoint contradicts historical archive evidence/);
});
test("v212 rejects signed v204 forensic archive endpoint substitution",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,handoff210Digest(x.cp1),
  x.f.tip,3,x.f.reportHash,Z,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /signed publication checkpoint contradicts historical archive evidence/);
});
test("v212 rejects changed signed v209 archive digest despite valid signers",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,Z,handoff210Digest(x.cp1),
  x.f.tip,3,x.f.reportHash,x.f.report.archiveDigest,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /signed publication checkpoint contradicts historical archive evidence/);
});
test("v212 rejects a signed publication checkpoint predecessor fork",t=>{
 const x=rotated212(t);
 const cp=x.makeCheckpoint(2,x.second.digest,Z,
  x.f.tip,3,x.f.reportHash,x.f.report.archiveDigest,1);
 assert.throws(()=>x.check(handoff210Digest(cp),x.second.digest,
  [x.handoffs[0],{rosterEpoch:1,checkpoint:cp}]),
  /historical publication handoff checkpoint rollback or fork/);
});
test("v212 refuses deleted v209 historical publication snapshot",t=>{
 const x=rotated212(t);
 x.db.db.prepare("DELETE FROM v209_snapshots WHERE sequence=1").run();
 assert.throws(()=>x.check(),/missing or surplus signed forensic publication snapshots/);
});
test("v212 rejects tampered original historical v209 evidence bytes",t=>{
 const x=rotated212(t);
 x.db.db.prepare("UPDATE v209_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/forensic publication archive SHA-256 chain corrupted/);
});
test("v212 rejects mutated underlying v204 forensic audit snapshot",t=>{
 const x=rotated212(t);
 x.f.x.db.db.prepare("UPDATE v204_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/forensic audit archive SHA-256 chain corrupted/);
});
test("v212 rejects mutated original v199 recovery evidence",t=>{
 const x=rotated212(t);
 x.f.x.f.x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/recovered archive hash chain corrupted/);
});
test("v212 never creates a missing v209 publication archive",t=>{
 const x=rotated212(t);
 const missing=path.join(path.dirname(x.file),"missing-v212.sqlite");
 assert.throws(()=>verifyRotatedPublicationArchive(missing,ARCHIVE_ID,
  x.f.x.file,x.f.x.f.x.file,x.handoffs,x.history,x.initialPins,x.rosterTip,
  x.checkpointTip,x.second.digest),/ENOENT/);
 assert.equal(fs.existsSync(missing),false);
});
test("v212 refuses mismatched independently authenticated checkpoint tip",t=>{
 const x=rotated212(t);
 assert.throws(()=>x.check(Z),/external historical checkpoint tip mismatch/);
});
