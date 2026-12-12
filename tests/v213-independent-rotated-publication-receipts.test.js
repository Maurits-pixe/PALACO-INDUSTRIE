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

const {DOMAIN:V213,genesis:receipt213Genesis,reportDigest:receipt213ReportDigest,
 receiptPayload:receipt213Payload,receiptDigest:receipt213Digest,
 verifyHistoricalExternalReceipts,detectExternalReceiptSplitView}=
 require("../security/v213-independent-rotated-publication-receipts");
function external213(t,count=2){
 const x=rotated212(t),a=createKeys(),b=createKeys(),rogue=createKeys();
 const recipientPins=[{id:"receiverA",publicKeyPem:a.pem},
  {id:"receiverB",publicKeyPem:b.pem}];
 const report=x.check(),reportHash=receipt213ReportDigest(report,ARCHIVE_ID);
 const entries=[];let prior=receipt213Genesis(ARCHIVE_ID);
 for(let sequence=1;sequence<=count;sequence++){
  const record={domain:V213,archiveId:ARCHIVE_ID,sequence,reportDigest:reportHash,
   archiveDigest:report.archiveDigest,checkpointDigest:report.checkpointDigest,
   rosterDigest:report.rosterDigest,publicationsChecked:report.publicationsChecked,
   previousReceiptDigest:prior};
  const receipts=[{recipientId:"receiverA",signature:sign(null,
   receipt213Payload(record,"receiverA"),a.privateKey).toString("base64")},
   {recipientId:"receiverB",signature:sign(null,
   receipt213Payload(record,"receiverB"),b.privateKey).toString("base64")}];
  const entry={record,receipts};
  entries.push(entry);prior=receipt213Digest(entry);
 }
 const tip=prior;
 function check(finalTip=tip,archiveHead=x.second.digest,rows=entries,
  witnessRosterTip=x.rosterTip){
  return verifyHistoricalExternalReceipts(x.file,ARCHIVE_ID,x.f.x.file,
   x.f.x.f.x.file,x.handoffs,x.history,x.initialPins,witnessRosterTip,
   x.checkpointTip,archiveHead,rows,recipientPins,finalTip);
 }
 function view(){
  return {filename:x.file,archiveId:ARCHIVE_ID,forensicFile:x.f.x.file,
   recoveryFile:x.f.x.f.x.file,handoffs:x.handoffs,history:x.history,
   initialPins:x.initialPins,externalRosterTip:x.rosterTip,
   externalCheckpointTip:x.checkpointTip,externalArchiveHead:x.second.digest,
   receipts:entries,recipientPins,externalReceiptTip:tip};
 }
 return {x,a,b,rogue,recipientPins,entries,report,reportHash,tip,check,view};
}
test("v213 independently verifies historical external receipts after witness rotation",t=>{
 const f=external213(t),r=f.check();
 assert.equal(r.verdict,"INDEPENDENT_ROTATED_PUBLICATION_RECEIPTS_ONLY");
 assert.equal(r.receiptsChecked,2);assert.equal(r.signaturesChecked,4);
 assert.equal(r.reportDigest,f.reportHash);
});
test("v213 verifies one signed externally anchored receipt",t=>{
 const f=external213(t,1);
 assert.equal(f.check().receiptsChecked,1);
});
test("v213 detects receipt history truncation against off-host terminal head",t=>{
 const f=external213(t);
 assert.throws(()=>f.check(f.tip,f.x.second.digest,[f.entries[0]]),
  /external historical receipt terminal anchor mismatch/);
});
test("v213 detects out-of-order historical receipt sequence",t=>{
 const f=external213(t);f.entries.reverse();
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 detects duplicated signed receipt history",t=>{
 const f=external213(t);f.entries[1]=structuredClone(f.entries[0]);
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects forged external recipient Ed25519 signature",t=>{
 const f=external213(t);
 f.entries[0].receipts[1].signature=sign(null,
  receipt213Payload(f.entries[0].record,"receiverB"),
  f.rogue.privateKey).toString("base64");
 assert.throws(()=>f.check(),/independent external receipt signature mismatch/);
});
test("v213 refuses missing second independent recipient",t=>{
 const f=external213(t);f.entries[0].receipts.pop();
 assert.throws(()=>f.check(),/two independently signed external receipts required/);
});
test("v213 rejects duplicate recipient ID in one historical receipt",t=>{
 const f=external213(t);f.entries[0].receipts[1].recipientId="receiverA";
 assert.throws(()=>f.check(),/duplicate external receipt identity/);
});
test("v213 rejects duplicate recipient public keys",t=>{
 const f=external213(t);f.recipientPins[1].publicKeyPem=f.a.pem;
 assert.throws(()=>f.check(),/receipt keys reused from independent checkpoint witnesses/);
});
test("v213 rejects retired v211 witness key used as external recipient",t=>{
 const f=external213(t);f.recipientPins[0].publicKeyPem=f.x.oldA.pem;
 assert.throws(()=>f.check(),/receipt keys reused from independent checkpoint witnesses/);
});
test("v213 rejects unrecognized signed external recipient identity",t=>{
 const f=external213(t);f.entries[0].receipts[0].recipientId="unknown";
 assert.throws(()=>f.check(),/untrusted or duplicate external receipt recipient/);
});
test("v213 rejects substituted forensic report digest",t=>{
 const f=external213(t);f.entries[0].record.reportDigest=Z;
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects substituted v209 archive head",t=>{
 const f=external213(t);f.entries[0].record.archiveDigest=Z;
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects substituted historical checkpoint terminal hash",t=>{
 const f=external213(t);f.entries[0].record.checkpointDigest=Z;
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects substituted v211 roster digest",t=>{
 const f=external213(t);f.entries[0].record.rosterDigest=Z;
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects altered publication count in a receipt",t=>{
 const f=external213(t);f.entries[0].record.publicationsChecked=4;
 assert.throws(()=>f.check(),/independent receipt replay, fork or mismatched forensic report/);
});
test("v213 rejects invalid separately anchored receipt terminal head",t=>{
 const f=external213(t);
 assert.throws(()=>f.check(Z),/external historical receipt terminal anchor mismatch/);
});
test("v213 rejects stale independently anchored v209 archive",t=>{
 const f=external213(t);
 assert.throws(()=>f.check(f.tip,f.x.first.digest),
  /externally authenticated publication archive head mismatch/);
});
test("v213 rejects tampered original v209 signed publication bytes",t=>{
 const f=external213(t);
 f.x.db.db.prepare("UPDATE v209_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>f.check(),/forensic publication archive SHA-256 chain corrupted/);
});
test("v213 rejects tampered original v199 recovery evidence",t=>{
 const f=external213(t);
 f.x.f.x.f.x.db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>f.check(),/recovered archive hash chain corrupted/);
});
test("v213 rejects explicit authorization injected into the signed record",t=>{
 const f=external213(t);f.entries[0].record.authorize="GO13";
 assert.throws(()=>f.check(),/invalid independent receipt evidence shape/);
});
test("v213 rejects accessor injection without invoking supplied getter",t=>{
 const f=external213(t);let calls=0;
 Object.defineProperty(f.entries[0].record,"sequence",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>f.check(),/receipt accessor forbidden/);
 assert.equal(calls,0);
});
test("v213 agrees on same independently validated external receipt history",t=>{
 const f=external213(t),r=detectExternalReceiptSplitView(f.view(),f.view());
 assert.equal(r.verdict,"NO_EXTERNAL_RECEIPT_CONFLICT_ONLY");
});
test("v213 detects different independently anchored valid forensic publication histories",t=>{
 const left=external213(t),right=external213(t);
 const r=detectExternalReceiptSplitView(left.view(),right.view());
 assert.equal(r.verdict,"EXTERNAL_RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED");
});
test("v213 refuses forged external branch tip before split-view comparison",t=>{
 const left=external213(t),right=external213(t);
 const view=right.view();view.externalReceiptTip=Z;
 assert.throws(()=>detectExternalReceiptSplitView(left.view(),view),
  /external historical receipt terminal anchor mismatch/);
});


const {genesis:receipt214Genesis,DurableExternalRecoveryReceiptArchive}=
 require("../security/v214-durable-external-recovery-receipt-archive");
function ready214(t){
 const f=external213(t,1),file=path.join(path.dirname(f.x.file),"external-v214.sqlite");
 const db=new DurableExternalRecoveryReceiptArchive(file,ARCHIVE_ID,f.x.f.x.file,f.x.f.x.f.x.file);
 t.after(()=>{try{db.close();}catch{}});
 db.bootstrap(receipt214Genesis(ARCHIVE_ID));
 function extend(){
  const sequence=f.entries.length+1,record={domain:V213,archiveId:ARCHIVE_ID,sequence,
   reportDigest:f.reportHash,archiveDigest:f.report.archiveDigest,
   checkpointDigest:f.report.checkpointDigest,rosterDigest:f.report.rosterDigest,
   publicationsChecked:f.report.publicationsChecked,
   previousReceiptDigest:receipt213Digest(f.entries.at(-1))};
  const receipts=[{recipientId:"receiverA",signature:sign(null,
   receipt213Payload(record,"receiverA"),f.a.privateKey).toString("base64")},
   {recipientId:"receiverB",signature:sign(null,
   receipt213Payload(record,"receiverB"),f.b.privateKey).toString("base64")}];
  f.entries.push({record,receipts});f.tip=receipt213Digest(f.entries.at(-1));
 }
 return {f,db,file,extend};
}
test("v214 durable external receipt archive reopens and independently audits",t=>{
 const {f,db,file,extend}=ready214(t),first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 extend();
 const second=db.append({...f.view(),externalReceiptTip:f.tip},first.digest);
 assert.equal(db.audit(second.digest).receiptsChecked,2);
 db.close();
 const reopened=new DurableExternalRecoveryReceiptArchive(file,ARCHIVE_ID,f.x.f.x.file,f.x.f.x.f.x.file);
 t.after(()=>reopened.close());
 assert.equal(reopened.audit(second.digest).snapshotsChecked,2);
 assert.equal(reopened.audit(second.digest).signaturesChecked,4);
});
test("v214 refuses duplicate replay and stale compare-and-swap head",t=>{
 const {f,db}=ready214(t),first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 assert.throws(()=>db.append({...f.view(),externalReceiptTip:f.tip},first.digest),/not strictly extended/);
 assert.throws(()=>db.append({...f.view(),externalReceiptTip:f.tip},receipt214Genesis(ARCHIVE_ID)),/stale external receipt archive predecessor/);
});
test("v214 refuses rewritten historical receipts",t=>{
 const {f,db,extend}=ready214(t);
 const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 extend();
 f.entries[0].receipts[0].signature=f.entries[1].receipts[0].signature;
 assert.throws(()=>db.append({...f.view(),externalReceiptTip:f.tip},first.digest),/signature mismatch/);
});
test("v214 rejects incorrect independently authenticated archive head",t=>{
 const {f,db}=ready214(t);const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 assert.throws(()=>db.audit(Z),/external receipt archive head mismatch/);
 assert.equal(db.audit(first.digest).snapshotsChecked,1);
});
test("v214 detects mutated persisted evidence after reopen",t=>{
 const {f,db}=ready214(t);const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 db.db.prepare("UPDATE v214_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>db.audit(first.digest),/historical external receipt chain corrupted/);
});
test("v214 detects deletion of committed receipt snapshot",t=>{
 const {f,db}=ready214(t);const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 db.db.prepare("DELETE FROM v214_snapshots WHERE sequence=1").run();
 assert.throws(()=>db.audit(first.digest),/missing or surplus external receipt snapshots/);
});
test("v214 rejects tampered persisted count even if external head is unchanged",t=>{
 const {f,db}=ready214(t);const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 db.db.prepare("UPDATE v214_snapshots SET receipts_count=99 WHERE sequence=1").run();
 assert.throws(()=>db.audit(first.digest),/historical external receipt chain corrupted/);
});
test("v214 detects tampered local head against separate external head",t=>{
 const {f,db}=ready214(t);const first=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
 db.db.prepare("UPDATE v214_head SET digest=? WHERE id=1").run(Z);
 assert.throws(()=>db.audit(first.digest),/external receipt archive head mismatch/);
});
test("v214 refuses duplicate archive bootstrap",t=>{
 const {db}=ready214(t);
 assert.throws(()=>db.bootstrap(receipt214Genesis(ARCHIVE_ID)),/already bootstrapped/);
});
test("v214 rejects malformed external genesis",t=>{
 const {db}=ready214(t);
 assert.throws(()=>db.bootstrap(Z),/external genesis mismatch/);
});
test("v214 rejects forged evidence accessor before calling it",t=>{
 const {f,db}=ready214(t),view={...f.view(),externalReceiptTip:f.tip};let called=0;
 Object.defineProperty(view,"receipts",{enumerable:true,get(){called++;return f.entries;}});
 assert.throws(()=>db.append(view,db.head().digest),/v214 accessor forbidden/);
 assert.equal(called,0);
});
test("v214 refuses unsigned or incomplete evidence in append",t=>{
 const {f,db}=ready214(t),view={...f.view(),externalReceiptTip:f.tip};
 view.receipts[0].receipts.pop();
 assert.throws(()=>db.append(view,db.head().digest),/two independently signed external receipts required/);
});


const {DOMAIN:V215,checkpointGenesis:cp215Genesis,
 checkpointPayload:cp215Payload,checkpointDigest:cp215Digest,
 verifyCheckpointChain:verify215Chain,verifyArchiveHandoff:verify215Handoff}=
 require("../security/v215-independent-durable-receipt-checkpoint-handoff");
function ready215(t,count=2){
 const {f,db,file,extend}=ready214(t),a=createKeys(),b=createKeys(),rogue=createKeys();
 const witnessPins=[{id:"checkpointA",publicKeyPem:a.pem},
  {id:"checkpointB",publicKeyPem:b.pem}];
 const checkpoints=[];let prior=cp215Genesis(ARCHIVE_ID),last=null;
 for(let i=0;i<count;i++){
  if(i)extend();
  last=db.append({...f.view(),externalReceiptTip:f.tip},db.head().digest);
  const record={domain:V215,archiveId:ARCHIVE_ID,sequence:i+1,
   archiveDigest:last.digest,previousCheckpointDigest:prior,
   evidenceDigest:db.db.prepare("SELECT evidence_digest FROM v214_snapshots WHERE sequence=?")
    .get(i+1).evidence_digest,
   externalReceiptTip:f.tip,receiptsChecked:last.receiptsChecked,
   signaturesChecked:last.signaturesChecked};
  const bytes=cp215Payload(record);
  const cp={record,signatures:[
   {witnessId:"checkpointA",signature:sign(null,bytes,a.privateKey).toString("base64")},
   {witnessId:"checkpointB",signature:sign(null,bytes,b.privateKey).toString("base64")}]};
  checkpoints.push(cp);prior=cp215Digest(cp);
 }
 const tip=prior,head=last.digest;
 function check(cps=checkpoints,checkpointTip=tip,archiveHead=head,pins=witnessPins){
  return verify215Handoff(file,ARCHIVE_ID,f.x.f.x.file,f.x.f.x.f.x.file,
   cps,pins,checkpointTip,archiveHead);
 }
 return {f,db,file,extend,a,b,rogue,witnessPins,checkpoints,tip,head,check};
}
test("v215 independent signed handoff replays complete durable receipt archive",t=>{
 const x=ready215(t),r=x.check();
 assert.equal(r.verdict,"INDEPENDENT_DURABLE_EXTERNAL_RECEIPT_HANDOFF_ONLY");
 assert.equal(r.snapshotsChecked,2);assert.equal(r.checkpointsChecked,2);
 assert.equal(r.receiptsChecked,2);assert.equal(r.signaturesChecked,4);
});
test("v215 verifies independently after closing and reopening durable archive",t=>{
 const x=ready215(t);x.db.close();assert.equal(x.check().snapshotsChecked,2);
});
test("v215 rejects forged Ed25519 archive checkpoint signature",t=>{
 const x=ready215(t);
 x.checkpoints[0].signatures[0].signature=sign(null,
  cp215Payload(x.checkpoints[0].record),x.rogue.privateKey).toString("base64");
 assert.throws(()=>x.check(),/archive checkpoint signature mismatch|independently anchored checkpoint tip mismatch/);
});
test("v215 detects truncated signed checkpoint history",t=>{
 const x=ready215(t);
 assert.throws(()=>x.check([x.checkpoints[0]]),/missing or surplus signed durable receipt snapshots or checkpoints/);
});
test("v215 rejects duplicated replay checkpoint",t=>{
 const x=ready215(t);x.checkpoints[1]=structuredClone(x.checkpoints[0]);
 assert.throws(()=>x.check(),/signed archive checkpoint contradicts historical receipts/);
});
test("v215 rejects stale external archive anchor",t=>{
 const x=ready215(t);assert.throws(()=>x.check(x.checkpoints,x.tip,Z),
  /externally authenticated durable archive head mismatch/);
});
test("v215 rejects forged separately supplied checkpoint tip",t=>{
 const x=ready215(t);assert.throws(()=>x.check(x.checkpoints,Z),
  /independently anchored checkpoint tip mismatch/);
});
test("v215 rejects recipient key reused for archive witness",t=>{
 const x=ready215(t);
 x.witnessPins[0].publicKeyPem=x.f.a.pem;
 assert.throws(()=>x.check(),/archive witness key reused or not independent/);
});
test("v215 rejects retired v211 witness key reused as checkpoint witness",t=>{
 const x=ready215(t);
 x.witnessPins[1].publicKeyPem=x.f.x.oldA.pem;
 assert.throws(()=>x.check(),/archive witness key reused or not independent/);
});
test("v215 rejects missing second independent witness",t=>{
 const x=ready215(t);x.checkpoints[0].signatures.pop();
 assert.throws(()=>x.check(),/two checkpoint signatures required/);
});
test("v215 rejects duplicate checkpoint witness identity",t=>{
 const x=ready215(t);x.checkpoints[0].signatures[1].witnessId="checkpointA";
 assert.throws(()=>x.check(),/duplicate checkpoint signer/);
});
test("v215 rejects tampered historical durable SQLite snapshot",t=>{
 const x=ready215(t);
 x.db.db.prepare("UPDATE v214_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/historical SHA-256 chain corrupted/);
});
test("v215 rejects persisted archive head rollback",t=>{
 const x=ready215(t);
 x.db.db.prepare("UPDATE v214_head SET sequence=1 WHERE id=1").run();
 assert.throws(()=>x.check(),/missing or surplus signed durable receipt snapshots or checkpoints/);
});
test("v215 rejects historical checkpoint receipt digest substitution",t=>{
 const x=ready215(t);x.checkpoints[1].record.externalReceiptTip=Z;
 assert.throws(()=>x.check(),/signed archive checkpoint contradicts historical receipts/);
});
test("v215 rejects accessor injection before invoking getter",t=>{
 const x=ready215(t),record=x.checkpoints[0].record;let calls=0;
 Object.defineProperty(record,"sequence",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>x.check(),/checkpoint accessors forbidden/);
 assert.equal(calls,0);
});
test("v215 rejects explicit GO13 authorization field on signed checkpoint",t=>{
 const x=ready215(t);x.checkpoints[0].record.authorize="GO13";
 assert.throws(()=>x.check(),/invalid checkpoint shape/);
});
test("v215 checkpoint chain rejects gaps independently of the archive",t=>{
 const x=ready215(t),chain=structuredClone(x.checkpoints);
 chain[1].record.sequence=3;
 assert.throws(()=>verify215Chain(chain,ARCHIVE_ID,x.witnessPins,x.tip),
  /checkpoint replay, gap, rollback or fork/);
});


const {DOMAIN:V216,rosterGenesis:roster216Genesis,
 transitionPayload:transition216Payload,transitionDigest:transition216Digest,
 verifyWitnessHistory:verify216Roster,verifyHistoricalHandoffs:verify216History,
 verifyRotatedArchiveHandoff:verify216Archive}=
 require("../security/v216-historical-durable-receipt-witness-succession");
function rotated216(t){
 const x=ready215(t),newA=createKeys(),newB=createKeys();
 const newPins=[{id:"successorA",publicKeyPem:newA.pem},
  {id:"successorB",publicKeyPem:newB.pem}];
 const initialTip=roster216Genesis(ARCHIVE_ID,x.witnessPins);
 const bytes=transition216Payload(ARCHIVE_ID,1,initialTip,newPins);
 const event={epoch:1,previousRosterDigest:initialTip,newWitnesses:newPins,
  signatures:[["checkpointA",x.a],["checkpointB",x.b],
   ["successorA",newA],["successorB",newB]].map(([witnessId,k])=>({
    witnessId,signature:sign(null,bytes,k.privateKey).toString("base64")}))};
 const history={domain:V216,transitions:[event]},rosterTip=transition216Digest(event);
 const cp=x.checkpoints[1],cpBytes=cp215Payload(cp.record);
 cp.signatures=[["successorA",newA],["successorB",newB]].map(([witnessId,k])=>({
  witnessId,signature:sign(null,cpBytes,k.privateKey).toString("base64")}));
 const checkpointTip=cp215Digest(cp);
 const handoffs=[{rosterEpoch:0,checkpoint:x.checkpoints[0]},
  {rosterEpoch:1,checkpoint:cp}];
 function check(h=handoffs,historyValue=history,pins=x.witnessPins,
  rosterAnchor=rosterTip,checkpointAnchor=checkpointTip,archiveAnchor=x.head){
  return verify216Archive(x.file,ARCHIVE_ID,x.f.x.f.x.file,
   x.f.x.f.x.f.x.file,h,historyValue,pins,rosterAnchor,checkpointAnchor,archiveAnchor);
 }
 return {...x,newA,newB,newPins,history,event,handoffs,rosterTip,checkpointTip,check};
}
test("v216 verifies complete archive history across rotated checkpoint witnesses",t=>{
 const x=rotated216(t),r=x.check();
 assert.equal(r.verdict,"ROTATED_DURABLE_RECEIPT_ARCHIVE_HANDOFF_ONLY");
 assert.equal(r.handoffsChecked,2);assert.equal(r.snapshotsChecked,2);
 assert.equal(r.receiptsChecked,2);assert.equal(r.signaturesChecked,4);
});
test("v216 verifies after SQLite closure with off-host independent anchors",t=>{
 const x=rotated216(t);x.db.close();
 assert.equal(x.check().rosterDigest,x.rosterTip);
});
test("v216 rejects deleted witness transition",t=>{
 const x=rotated216(t),h={domain:V216,transitions:[]};
 assert.throws(()=>x.check(x.handoffs,h),/external witness roster tip mismatch/);
});
test("v216 rejects forged historical successor transition",t=>{
 const x=rotated216(t);
 x.event.signatures[3].signature=sign(null,
  transition216Payload(ARCHIVE_ID,1,x.event.previousRosterDigest,x.newPins),
  x.rogue.privateKey).toString("base64");
 assert.throws(()=>x.check(),/historical witness transition signature mismatch/);
});
test("v216 rejects retired key signing after rotation",t=>{
 const x=rotated216(t),cp=x.handoffs[1].checkpoint;
 cp.signatures[1].witnessId="checkpointB";
 cp.signatures[1].signature=sign(null,cp215Payload(cp.record),x.b.privateKey).toString("base64");
 assert.throws(()=>x.check(),/retired or untrusted receipt checkpoint witness/);
});
test("v216 rejects handoff epoch rollback",t=>{
 const x=rotated216(t);x.handoffs[1].rosterEpoch=0;
 assert.throws(()=>x.check(),/retired or untrusted receipt checkpoint witness|unused terminal historical witness transition/);
});
test("v216 rejects checkpoint gap",t=>{
 const x=rotated216(t);x.handoffs[1].checkpoint.record.sequence=3;
 assert.throws(()=>x.check(),/historical receipt checkpoint replay, gap or fork/);
});
test("v216 rejects externally anchored roster fork",t=>{
 const x=rotated216(t);
 assert.throws(()=>x.check(x.handoffs,x.history,x.witnessPins,Z),
  /external witness roster tip mismatch/);
});
test("v216 rejects independently anchored checkpoint fork",t=>{
 const x=rotated216(t);
 assert.throws(()=>x.check(x.handoffs,x.history,x.witnessPins,x.rosterTip,Z),
  /external historical receipt checkpoint tip mismatch/);
});
test("v216 rejects forged archive terminal head",t=>{
 const x=rotated216(t);
 assert.throws(()=>x.check(x.handoffs,x.history,x.witnessPins,
  x.rosterTip,x.checkpointTip,Z),/externally authenticated durable archive head mismatch/);
});
test("v216 rejects reused retired Ed25519 witness key in successor roster",t=>{
 const x=rotated216(t);x.event.newWitnesses[0].publicKeyPem=x.a.pem;
 assert.throws(()=>x.check(),/reused or forbidden historical witness key/);
});
test("v216 rejects historical signer identities reused under fresh keys",t=>{
 const x=rotated216(t);x.event.newWitnesses[0].id="checkpointA";
 assert.throws(()=>x.check(),/retired historical witness identity reused/);
});
test("v216 rejects successor key reused from receipt recipient",t=>{
 const x=rotated216(t);
 x.event.newWitnesses[0].publicKeyPem=x.f.a.pem;
 assert.throws(()=>x.check(),/reused or forbidden historical witness key|historical witness transition signature mismatch/);
});
test("v216 rejects missing transition cosignature",t=>{
 const x=rotated216(t);x.event.signatures.pop();
 assert.throws(()=>x.check(),/four transition signatures required/);
});
test("v216 rejects accessor injection in historical transition",t=>{
 const x=rotated216(t);let calls=0;
 Object.defineProperty(x.event,"epoch",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>x.check(),/historical witness accessors forbidden/);
 assert.equal(calls,0);
});
test("v216 rejects GO13 authorization injected into the witness history",t=>{
 const x=rotated216(t);x.history.authorize="GO13";
 assert.throws(()=>x.check(),/invalid historical witness evidence/);
});
test("v216 rejects changed historical durable archive evidence",t=>{
 const x=rotated216(t);
 x.db.db.prepare("UPDATE v214_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>x.check(),/historical SHA-256 chain corrupted/);
});


const {detectHistoricalWitnessSplitView}=require("../security/v217-historical-witness-split-view-quarantine");
const {genesis:incident217Genesis,DurableSplitViewIncidentRegister}=
 require("../security/v217-durable-split-view-incident-register");
function view217(f){
 return {filename:f.file,archiveId:ARCHIVE_ID,
  forensicFile:f.f.x.f.x.file,recoveryFile:f.f.x.f.x.f.x.file,
  handoffs:f.handoffs,history:f.history,initialPins:f.witnessPins,
  externalRosterTip:f.rosterTip,externalCheckpointTip:f.checkpointTip,
  externalArchiveHead:f.head};
}
function conflict217(t){
 const left=rotated216(t),right=rotated216(t);
 const evidence={left:view217(left),right:view217(right)};
 return {left,right,evidence};
}
function incident217(t){
 const f=conflict217(t),file=path.join(path.dirname(f.left.file),"incidents-v217.sqlite");
 const db=new DurableSplitViewIncidentRegister(file,ARCHIVE_ID);
 t.after(()=>{try{db.close();}catch{}});
 db.bootstrap(incident217Genesis(ARCHIVE_ID));
 return {...f,file,db};
}
test("v217 returns no conflict for identical independently verified historical view",t=>{
 const x=rotated216(t),view=view217(x),r=detectHistoricalWitnessSplitView(view,view);
 assert.equal(r.verdict,"NO_HISTORICAL_WITNESS_CONFLICT_ONLY");
 assert.equal(r.divergentRosterEpoch,null);
 assert.equal(r.divergentCheckpointSequence,null);
 assert.equal(r.releaseAllowed,false);
});
test("v217 quarantines valid but conflicting historical witnessed archives",t=>{
 const {evidence}=conflict217(t),r=detectHistoricalWitnessSplitView(evidence.left,evidence.right);
 assert.equal(r.verdict,"HISTORICAL_WITNESS_SPLIT_VIEW_QUARANTINED");
 assert.equal(r.divergentRosterEpoch,0);
 assert.equal(r.divergentCheckpointSequence,1);
 assert.equal(r.authorization,"DENY");assert.equal(r.releaseAllowed,false);
});
test("v217 incident digest is stable under reversed evidence-view order",t=>{
 const {evidence}=conflict217(t);
 const a=detectHistoricalWitnessSplitView(evidence.left,evidence.right);
 const b=detectHistoricalWitnessSplitView(evidence.right,evidence.left);
 assert.equal(a.incidentDigest,b.incidentDigest);
});
test("v217 refuses forged off-host roster anchor before comparison",t=>{
 const {evidence}=conflict217(t);evidence.right.externalRosterTip=Z;
 assert.throws(()=>detectHistoricalWitnessSplitView(evidence.left,evidence.right),
  /external witness roster tip mismatch/);
});
test("v217 refuses forged checkpoint anchor before comparison",t=>{
 const {evidence}=conflict217(t);evidence.right.externalCheckpointTip=Z;
 assert.throws(()=>detectHistoricalWitnessSplitView(evidence.left,evidence.right),
  /external historical receipt checkpoint tip mismatch/);
});
test("v217 refuses modified stored receipt evidence before comparison",t=>{
 const {left,evidence}=conflict217(t);
 left.db.db.prepare("UPDATE v214_snapshots SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>detectHistoricalWitnessSplitView(evidence.left,evidence.right),
  /historical SHA-256 chain corrupted/);
});
test("v217 rejects accessor injection before invoking it",t=>{
 const {evidence}=conflict217(t);let calls=0;
 Object.defineProperty(evidence.right,"archiveId",{enumerable:true,get(){calls++;return ARCHIVE_ID;}});
 assert.throws(()=>detectHistoricalWitnessSplitView(evidence.left,evidence.right),
  /split-view accessors forbidden/);
 assert.equal(calls,0);
});
test("v217 prevents approval field from being injected into evidence",t=>{
 const {evidence}=conflict217(t);evidence.left.authorize="GO13";
 assert.throws(()=>detectHistoricalWitnessSplitView(evidence.left,evidence.right),
  /invalid split-view evidence shape/);
});
test("v217 persists quarantined independently validated incident and audits after reopening",t=>{
 const {evidence,db,file}=incident217(t);
 const stored=db.append(evidence,db.head().digest);
 assert.equal(stored.verdict,"SPLIT_VIEW_INCIDENT_QUARANTINED_ONLY");
 db.close();
 const reopened=new DurableSplitViewIncidentRegister(file,ARCHIVE_ID);
 t.after(()=>reopened.close());
 const report=reopened.audit(stored.digest);
 assert.equal(report.incidentsChecked,1);
 assert.equal(report.releaseAllowed,false);
});
test("v217 refuses duplicate recorded conflict replay",t=>{
 const {evidence,db}=incident217(t);
 const first=db.append(evidence,db.head().digest);
 assert.throws(()=>db.append(evidence,first.digest),/duplicate incident replay/);
 assert.equal(db.audit(first.digest).incidentsChecked,1);
});
test("v217 refuses stale external incident CAS head",t=>{
 const {evidence,db}=incident217(t);
 db.append(evidence,db.head().digest);
 assert.throws(()=>db.append(evidence,incident217Genesis(ARCHIVE_ID)),
  /stale independently authenticated incident head/);
});
test("v217 rejects non-conflicting history as an incident",t=>{
 const {left,db}=incident217(t),v=view217(left);
 assert.throws(()=>db.append({left:v,right:v},db.head().digest),
  /nonconflicting or wrong-archive incident cannot be recorded/);
});
test("v217 audit rejects truncated incident archive",t=>{
 const {evidence,db}=incident217(t);
 const first=db.append(evidence,db.head().digest);
 db.db.prepare("DELETE FROM v217_incidents WHERE sequence=1").run();
 assert.throws(()=>db.audit(first.digest),/incident truncation or surplus detected/);
});
test("v217 audit rejects tampered incident proof bytes",t=>{
 const {evidence,db}=incident217(t);
 const first=db.append(evidence,db.head().digest);
 db.db.prepare("UPDATE v217_incidents SET evidence_json='{}' WHERE sequence=1").run();
 assert.throws(()=>db.audit(first.digest),/historical incident chain corrupted/);
});
test("v217 audit rejects altered incident head",t=>{
 const {evidence,db}=incident217(t);
 const first=db.append(evidence,db.head().digest);
 db.db.prepare("UPDATE v217_head SET digest=? WHERE id=1").run(Z);
 assert.throws(()=>db.audit(first.digest),/external incident archive head mismatch/);
});
test("v217 rejects unknown externally authenticated incident head",t=>{
 const {evidence,db}=incident217(t);
 const first=db.append(evidence,db.head().digest);
 assert.throws(()=>db.audit(Z),/external incident archive head mismatch/);
 assert.equal(db.audit(first.digest).incidentsChecked,1);
});
