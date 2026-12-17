"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis:incidentGenesis}=require("../security/v191-durable-incident-registry");
const {payload,checkpointHash,rootCheckpointDigest}=require("../security/v192-independent-checkpoint-witness");
const {DOMAIN:PD,genesisRosterDigest,publicationPayload}=require("../security/v193-historical-witness-publication");
const {publicationDigest,receiptGenesis,receiptPayload,receiptHash}=require("../security/v194-independent-transparency-receipts");
const {genesis,DurableTransparencyArchive}=require("../security/v195-durable-transparency-archive");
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

function inputs(f){return {bundle:f.bundle,history:f.history,registryId:ID,initialPins:f.initialPins,rosterTip:f.rosterTip,checkpointTip:checkpointHash(f.bundle.publications.at(-1).checkpoint),receivers:f.pins};}
function ready(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"v195-")),filename=path.join(dir,"db.sqlite");
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const archive=new DurableTransparencyArchive(filename,"archive-test");
 t.after(()=>{try{archive.close();}catch{}});
 archive.bootstrap(genesis("archive-test"));return {archive,filename};
}
function extend(f){
 const prev=f.bundle.publications.at(-1).checkpoint;
 const record={domain:"PALACO-INDUSTRIE/v192/incident-checkpoint-witness/1",registryId:ID,sequence:prev.record.sequence+1,registryDigest:"b".repeat(64),previousCheckpointDigest:checkpointHash(prev)};
 const bytes=payload(record);
 const cp={record,signatures:[{witnessId:"w1",signature:sign(null,bytes,f.w1.privateKey).toString("base64")},{witnessId:"w2",signature:sign(null,bytes,f.w2.privateKey).toString("base64")}]};
 const pub=f.publication(cp),ph=publicationDigest(pub,ID);
 for(const ledger of f.bundle.receiverLedgers){
  const k=ledger.receiverId==="r1"?f.r1:f.r2,previousDigest=receiptHash(ledger.receipts.at(-1));
  const receipt={registryId:ID,receiverId:ledger.receiverId,sequence:record.sequence,publicationHash:ph,previousDigest,signature:sign(null,receiptPayload(ID,ledger.receiverId,record.sequence,ph,previousDigest),k.privateKey).toString("base64")};
  ledger.receipts.push(receipt);f.pins.find(x=>x.id===ledger.receiverId).trustedReceiptTip=receiptHash(receipt);
 }
 f.bundle.publications.push(pub);
}

const {DOMAIN:CD,checkpointGenesis,checkpointPayload,checkpointDigest,
 verifyCheckpointSuccession,verifyRecoveredArchive,detectRecoverySplitView}=
 require("../security/v196-archive-checkpoint-recovery");
const ARCHIVE="archive-test";
function fixtures(){
 const witness1=makeKey(),witness2=makeKey(),attacker=makeKey();
 const pins=[{id:"w1",publicKeyPem:witness1.pem},{id:"w2",publicKeyPem:witness2.pem}];
 function signed(sequence,archiveDigest,previousCheckpointDigest=checkpointGenesis(ARCHIVE)){
  const record={domain:CD,archiveId:ARCHIVE,sequence,archiveDigest,previousCheckpointDigest};
  const bytes=checkpointPayload(record);
  return {record,signatures:[
   {witnessId:"w1",signature:sign(null,bytes,witness1.privateKey).toString("base64")},
   {witnessId:"w2",signature:sign(null,bytes,witness2.privateKey).toString("base64")}
  ]};
 }
 const cp0=signed(0,genesis(ARCHIVE));
 return {witness1,witness2,attacker,pins,signed,cp0};
}
test("v196 independently signed genesis checkpoint chain",()=>{
 const f=fixtures(),r=verifyCheckpointSuccession([f.cp0],ARCHIVE,f.pins,checkpointDigest(f.cp0));
 assert.equal(r.sequence,0);
});
test("v196 recovers empty persisted archive against signed genesis",t=>{
 const {archive,filename}=ready(t),f=fixtures();
 const r=verifyRecoveredArchive(filename,ARCHIVE,[f.cp0],f.pins,
  checkpointDigest(f.cp0),archive.head().digest);
 assert.equal(r.snapshotsChecked,0);
});
test("v196 checks full archive receipts against a signed recovery checkpoint",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const saved=archive.append(inputs(data),archive.head().digest);
 const cp1=f.signed(1,saved.digest,checkpointDigest(f.cp0));
 const r=verifyRecoveredArchive(filename,ARCHIVE,[f.cp0,cp1],f.pins,
  checkpointDigest(cp1),saved.digest);
 assert.equal(r.snapshotsChecked,1);
 assert.equal(r.receiptsChecked,4);
});
test("v196 accepts complete two-snapshot recovery with immutable receipt prefixes",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const first=archive.append(inputs(data),archive.head().digest);
 extend(data);
 const second=archive.append(inputs(data),first.digest);
 const cp1=f.signed(1,first.digest,checkpointDigest(f.cp0));
 const cp2=f.signed(2,second.digest,checkpointDigest(cp1));
 const r=verifyRecoveredArchive(filename,ARCHIVE,[f.cp0,cp1,cp2],f.pins,
  checkpointDigest(cp2),second.digest);
 assert.equal(r.snapshotsChecked,2);assert.equal(r.receiptsChecked,6);
});
test("v196 refuses stale archive head after restart",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const saved=archive.append(inputs(data),archive.head().digest);
 const cp1=f.signed(1,saved.digest,checkpointDigest(f.cp0));
 assert.throws(()=>verifyRecoveredArchive(filename,ARCHIVE,[f.cp0,cp1],f.pins,
  checkpointDigest(cp1),genesis(ARCHIVE)),/externally anchored/);
});
test("v196 refuses checkpoint that is missing the current archive head",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const saved=archive.append(inputs(data),archive.head().digest);
 assert.throws(()=>verifyRecoveredArchive(filename,ARCHIVE,[f.cp0],f.pins,
  checkpointDigest(f.cp0),saved.digest),/uncheckpointed recovered archive head/);
});
test("v196 refuses checkpoint whose archive digest was forged",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const saved=archive.append(inputs(data),archive.head().digest);
 const forged=f.signed(1,Z,checkpointDigest(f.cp0));
 assert.throws(()=>verifyRecoveredArchive(filename,ARCHIVE,[f.cp0,forged],f.pins,
  checkpointDigest(forged),saved.digest),/signed recovery checkpoint conflicts/);
});
test("v196 detects independent archive checkpoint signature forgery",()=>{
 const f=fixtures(),cp=f.signed(0,genesis(ARCHIVE));
 const bytes=checkpointPayload(cp.record);
 cp.signatures[1].signature=sign(null,bytes,f.attacker.privateKey).toString("base64");
 assert.throws(()=>verifyCheckpointSuccession([cp],ARCHIVE,f.pins,checkpointDigest(cp)),
 /archive witness signature mismatch/);
});
test("v196 rejects duplicated witness key",()=>{
 const f=fixtures(),pins=[f.pins[0],{id:"w2",publicKeyPem:f.witness1.pem}];
 assert.throws(()=>verifyCheckpointSuccession([f.cp0],ARCHIVE,pins,
  checkpointDigest(f.cp0)),/nonindependent archive witness keys/);
});
test("v196 detects checkpoint chain predecessor fork",()=>{
 const f=fixtures(),cp1=f.signed(1,A,Z);
 assert.throws(()=>verifyCheckpointSuccession([f.cp0,cp1],ARCHIVE,f.pins,
  checkpointDigest(cp1)),/archive checkpoint replay or fork/);
});
test("v196 refuses truncated checkpoint history against independently pinned tip",()=>{
 const f=fixtures(),cp1=f.signed(1,A,checkpointDigest(f.cp0));
 assert.throws(()=>verifyCheckpointSuccession([f.cp0],ARCHIVE,f.pins,
  checkpointDigest(cp1)),/external archive checkpoint tip mismatch/);
});
test("v196 checks archive row SHA256 against altered bytes",t=>{
 const {archive,filename}=ready(t),f=fixtures(),data=setup();
 const saved=archive.append(inputs(data),archive.head().digest);
 const cp1=f.signed(1,saved.digest,checkpointDigest(f.cp0));
 archive.db.prepare("UPDATE v195_snapshots SET archive_json='{}'").run();
 assert.throws(()=>verifyRecoveredArchive(filename,ARCHIVE,[f.cp0,cp1],f.pins,
  checkpointDigest(cp1),saved.digest),/recovered archive lineage corrupt/);
});
test("v196 rejects missing database rather than creating replacement",t=>{
 const {filename}=ready(t),f=fixtures(),missing=path.join(path.dirname(filename),"missing.sqlite");
 assert.throws(()=>verifyRecoveredArchive(missing,ARCHIVE,[f.cp0],f.pins,
  checkpointDigest(f.cp0),genesis(ARCHIVE)),/ENOENT/);
 assert.equal(fs.existsSync(missing),false);
});
test("v196 split view detects two authentic conflicting signed archive heads",()=>{
 const f=fixtures(),left=f.signed(1,A,checkpointDigest(f.cp0));
 const right=f.signed(1,"b".repeat(64),checkpointDigest(f.cp0));
 const r=detectRecoverySplitView([f.cp0,left],[f.cp0,right],ARCHIVE,f.pins,
  checkpointDigest(left),checkpointDigest(right));
 assert.equal(r.verdict,"RECOVERY_SPLIT_VIEW_DETECTED");
 assert.equal(r.divergentSequence,1);
});
test("v196 correctly identifies identical recovered checkpoint views",()=>{
 const f=fixtures(),r=detectRecoverySplitView([f.cp0],[f.cp0],ARCHIVE,f.pins,
  checkpointDigest(f.cp0),checkpointDigest(f.cp0));
 assert.equal(r.verdict,"NO_RECOVERY_SPLIT_VIEW_ONLY");
});
test("v196 rejects untrusted extra fields in checkpoint",()=>{
 const f=fixtures();f.cp0.record.approved=true;
 assert.throws(()=>verifyCheckpointSuccession([f.cp0],ARCHIVE,f.pins,Z),
  /invalid recovery evidence shape/);
});
test("v196 rejects accessors without invoking them",()=>{
 const f=fixtures();let calls=0;
 Object.defineProperty(f.cp0.record,"sequence",{enumerable:true,get(){calls++;return 0;}});
 assert.throws(()=>verifyCheckpointSuccession([f.cp0],ARCHIVE,f.pins,Z),
  /recovery evidence accessor forbidden/);
 assert.equal(calls,0);
});
