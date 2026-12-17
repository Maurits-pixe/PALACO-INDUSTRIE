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
test("v195 independently anchored initial ledger",t=>{const {archive}=ready(t);assert.equal(archive.audit(archive.head().digest).snapshotsChecked,0);});
test("v195 atomic receipt and publication archive",t=>{const {archive}=ready(t),f=setup();const r=archive.append(inputs(f),archive.head().digest);assert.equal(archive.audit(r.digest).receiptsChecked,4);});
test("v195 reopen durable evidence",t=>{const {archive,filename}=ready(t),f=setup();const r=archive.append(inputs(f),archive.head().digest);const other=new DurableTransparencyArchive(filename,"archive-test");try{assert.equal(other.audit(r.digest).publicationsChecked,2);}finally{other.close();}});
test("v195 strict sequence extension",t=>{const {archive}=ready(t),f=setup();const old=archive.append(inputs(f),archive.head().digest);extend(f);const next=archive.append(inputs(f),old.digest);assert.equal(archive.audit(next.digest).receiptsChecked,6);});
test("v195 replay unchanged snapshot refused",t=>{const {archive}=ready(t),f=setup();archive.append(inputs(f),archive.head().digest);assert.throws(()=>archive.append(inputs(f),archive.head().digest),/non-incremental/);});
test("v195 rejects stale authenticated predecessor",t=>{const {archive}=ready(t),f=setup(),old=archive.head().digest;archive.append(inputs(f),old);extend(f);assert.throws(()=>archive.append(inputs(f),old),/stale/);});
test("v195 rejects invalid new receipt without partial commit",t=>{const {archive}=ready(t),f=setup();f.bundle.receiverLedgers[0].receipts.pop();assert.throws(()=>archive.append(inputs(f),archive.head().digest),/missing or surplus/);assert.equal(archive.head().sequence,0);});
test("v195 audit denies wrong external head",t=>{const {archive}=ready(t),f=setup();archive.append(inputs(f),archive.head().digest);assert.throws(()=>archive.audit(Z),/external archive end anchor/);});
test("v195 audit detects tampered archive bytes",t=>{const {archive}=ready(t),f=setup(),saved=archive.append(inputs(f),archive.head().digest);archive.db.prepare("UPDATE v195_snapshots SET archive_json='{}'").run();assert.throws(()=>archive.audit(saved.digest),/snapshot chain corrupted/);});
test("v195 audit detects deleted snapshot",t=>{const {archive}=ready(t),f=setup(),saved=archive.append(inputs(f),archive.head().digest);archive.db.prepare("DELETE FROM v195_snapshots").run();assert.throws(()=>archive.audit(saved.digest),/missing or surplus/);});
test("v195 audit detects forged predecessor",t=>{const {archive}=ready(t),f=setup(),saved=archive.append(inputs(f),archive.head().digest);archive.db.prepare("UPDATE v195_snapshots SET previous_digest=?").run(Z);assert.throws(()=>archive.audit(saved.digest),/snapshot chain corrupted/);});
test("v195 prevents rebootstrap",t=>{const {archive}=ready(t);assert.throws(()=>archive.bootstrap(genesis("archive-test")) ,/already initialized/);});
test("v195 requires separate genesis anchor",t=>{const dir=fs.mkdtempSync(path.join(os.tmpdir(),"v195-"));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const a=new DurableTransparencyArchive(path.join(dir,"db"),"archive-test");try{assert.throws(()=>a.bootstrap(Z),/genesis anchor/);assert.equal(a.head(),null);}finally{a.close();}});
test("v195 refuses altered independent receiver pin",t=>{const {archive}=ready(t),f=setup();archive.append(inputs(f),archive.head().digest);extend(f);f.pins[0].publicKeyPem=f.r2.pem;assert.throws(()=>archive.append(inputs(f),archive.head().digest),/receiver/);});
test("v195 rejects relative database path",()=>{assert.throws(()=>new DurableTransparencyArchive("relative.sqlite","archive-test"),/absolute/);});
