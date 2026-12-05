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
const ARCHIVE_ID="palaco-v199";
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
test("v199 initializes independently anchored empty archive",t=>{
 const {db}=ready(t);assert.equal(db.audit(db.head().digest).snapshotsChecked,0);
});
test("v199 atomically records two complete recovery recipient histories",t=>{
 const {db}=ready(t),f=complete();
 const saved=db.append(f.evidence(),db.head().digest);
 assert.equal(saved.verdict,"DURABLE_RECOVERY_RECEIPTS_ONLY");
 assert.equal(db.audit(saved.digest).receiptsChecked,4);
});
test("v199 reopens persisted recovery receipts and rechecks signatures",t=>{
 const {db,file}=ready(t),f=complete(),saved=db.append(f.evidence(),db.head().digest);
 const reopened=new DurableRecoveryReceiptArchive(file,ARCHIVE_ID);
 try{assert.equal(reopened.audit(saved.digest).publicationsChecked,2);}
 finally{reopened.close();}
});
test("v199 verifies complete strict extension of both receipt chains",t=>{
 const {db}=ready(t),f=complete();
 const first=db.append(f.evidence(),db.head().digest);f.extend();
 const second=db.append(f.evidence(),first.digest);
 assert.equal(second.publicationsChecked,3);
 assert.equal(db.audit(second.digest).receiptsChecked,6);
});
test("v199 rejects unchanged snapshot replay",t=>{
 const {db}=ready(t),f=complete();db.append(f.evidence(),db.head().digest);
 assert.throws(()=>db.append(f.evidence(),db.head().digest),/nonextending publication history/);
 assert.equal(db.head().sequence,1);
});
test("v199 rejects stale independently authenticated predecessor",t=>{
 const {db}=ready(t),f=complete(),initial=db.head().digest;
 db.append(f.evidence(),initial);f.extend();
 assert.throws(()=>db.append(f.evidence(),initial),/stale or unauthenticated/);
});
test("v199 rejects duplicate write through another database connection",t=>{
 const {db,file}=ready(t),f=complete(),other=new DurableRecoveryReceiptArchive(file,ARCHIVE_ID);
 t.after(()=>other.close());
 const original=db.head().digest;
 db.append(f.evidence(),original);f.extend();
 assert.throws(()=>other.append(f.evidence(),original),/stale or unauthenticated/);
});
test("v199 fails closed on missing signed receipt without partial write",t=>{
 const {db}=ready(t),f=complete();
 f.h.bundle.recipientLedgers[0].receipts.pop();
 assert.throws(()=>db.append(f.evidence(),db.head().digest),/missing or surplus signed recovery receipts/);
 assert.equal(db.audit(db.head().digest).snapshotsChecked,0);
});
test("v199 rejects incorrect external genesis",t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v199-"));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const db=new DurableRecoveryReceiptArchive(path.join(dir,"db"),ARCHIVE_ID);
 try{assert.throws(()=>db.bootstrap(Z),/independent archive genesis mismatch/);assert.equal(db.head(),null);}
 finally{db.close();}
});
test("v199 refuses repeated archive bootstrap",t=>{
 const {db}=ready(t);
 assert.throws(()=>db.bootstrap(archiveGenesis(ARCHIVE_ID)),/already initialized/);
});
test("v199 denies stale trusted archive audit anchor",t=>{
 const {db}=ready(t),f=complete();
 db.append(f.evidence(),db.head().digest);
 assert.throws(()=>db.audit(Z),/external recovery archive head mismatch/);
});
test("v199 detects evidence byte manipulation on audit",t=>{
 const {db}=ready(t),f=complete(),saved=db.append(f.evidence(),db.head().digest);
 db.db.prepare("UPDATE v199_snapshots SET evidence_json='{}'").run();
 assert.throws(()=>db.audit(saved.digest),/recovery archive chain or evidence corrupted/);
});
test("v199 detects deleted signed receipt archive snapshot",t=>{
 const {db}=ready(t),f=complete(),saved=db.append(f.evidence(),db.head().digest);
 db.db.prepare("DELETE FROM v199_snapshots").run();
 assert.throws(()=>db.audit(saved.digest),/missing or surplus recovered receipt snapshots/);
});
test("v199 rejects changed chain predecessor",t=>{
 const {db}=ready(t),f=complete(),saved=db.append(f.evidence(),db.head().digest);
 db.db.prepare("UPDATE v199_snapshots SET previous_digest=?").run(Z);
 assert.throws(()=>db.audit(saved.digest),/recovery archive chain or evidence corrupted/);
});
test("v199 rejects missing receipt after valid extension",t=>{
 const {db}=ready(t),f=complete();
 const first=db.append(f.evidence(),db.head().digest);
 f.extend();f.h.bundle.recipientLedgers[1].receipts.pop();
 assert.throws(()=>db.append(f.evidence(),first.digest),/missing or surplus signed recovery receipts/);
 assert.equal(db.audit(first.digest).snapshotsChecked,1);
});
test("v199 blocks recovery recipient key substitution",t=>{
 const {db}=ready(t),f=complete(),first=db.append(f.evidence(),db.head().digest);
 f.extend();f.h.pins[0].publicKeyPem=f.h.r2.pem;
 assert.throws(()=>db.append(f.evidence(),first.digest),/recipient key not independent/);
});
test("v199 rejects wrong archive identity even with authentic evidence",t=>{
 const {db}=ready(t),f=complete();const e=f.evidence();e.archiveId="other";
 assert.throws(()=>db.append(e,db.head().digest),/archive identity|identity substitution|recovery roster|recovery publication/);
});
test("v199 refuses relative database file path",()=>{
 assert.throws(()=>new DurableRecoveryReceiptArchive("relative.sqlite",ARCHIVE_ID),/absolute/);
});
