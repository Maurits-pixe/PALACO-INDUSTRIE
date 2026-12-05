"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyHistoricalExternalReceipts}=require("./v213-independent-rotated-publication-receipts");
const DOMAIN="PALACO-INDUSTRIE/v214/durable-external-recovery-receipt-archive/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
const FIELDS=["filename","archiveId","forensicFile","recoveryFile","handoffs","history",
 "initialPins","externalRosterTip","externalCheckpointTip","externalArchiveHead",
 "receipts","recipientPins","externalReceiptTip"];
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid externally anchored digest");}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(JSON.stringify([DOMAIN,"GENESIS",archiveId]));
}
function entryDigest(sequence,previous,evidenceDigest,receiptCount){
 if(!Number.isSafeInteger(sequence)||sequence<1||!Number.isSafeInteger(receiptCount)||
  receiptCount<1)deny("invalid durable receipt archive sequence");
 digest(previous);digest(evidenceDigest);
 return hash(JSON.stringify([DOMAIN,"ENTRY",sequence,previous,evidenceDigest,receiptCount]));
}
function safeFile(filename,existing=false){
 if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute SQLite path required");
 const parent=path.dirname(filename);
 if(fs.realpathSync.native(parent)!==parent||
  !fs.lstatSync(parent).isDirectory()||fs.lstatSync(parent).isSymbolicLink()){
  deny("unsafe SQLite parent");
 }
 try{const st=fs.lstatSync(filename);if(!st.isFile()||st.isSymbolicLink())deny("unsafe SQLite file");}
 catch(e){if(e.code!=="ENOENT"||existing)throw e;}
 return filename;
}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid v214 evidence shape");
 for(const n of names)if(!Object.prototype.hasOwnProperty.call(Object.getOwnPropertyDescriptor(x,n)||{},"value")){
  deny("v214 accessor forbidden");
 }
}
function validated(value,archiveId,forensicFile,recoveryFile){
 exact(value,FIELDS);
 let bytes;try{bytes=JSON.stringify(value);}catch{deny("unserializable v214 evidence");}
 if(typeof bytes!=="string"||Buffer.byteLength(bytes,"utf8")>4000000)deny("oversized v214 evidence");
 let v;try{v=JSON.parse(bytes);}catch{deny("unparseable v214 evidence");}
 exact(v,FIELDS);
 if(v.archiveId!==archiveId||v.forensicFile!==forensicFile||
  v.recoveryFile!==recoveryFile)deny("v214 source substitution");
 const report=verifyHistoricalExternalReceipts(v.filename,v.archiveId,v.forensicFile,
  v.recoveryFile,v.handoffs,v.history,v.initialPins,v.externalRosterTip,
  v.externalCheckpointTip,v.externalArchiveHead,v.receipts,v.recipientPins,
  v.externalReceiptTip);
 return {bytes,v,report};
}
function extendsHistory(oldData,newData){
 for(const key of FIELDS.filter(k=>k!=="receipts"&&k!=="externalReceiptTip")){
  if(JSON.stringify(oldData[key])!==JSON.stringify(newData[key])){
   deny("historical external receipt trust anchor rewritten");
  }
 }
 if(!Array.isArray(oldData.receipts)||!Array.isArray(newData.receipts)||
  newData.receipts.length<=oldData.receipts.length){
  deny("external receipt history not strictly extended");
 }
 for(let i=0;i<oldData.receipts.length;i++){
  if(JSON.stringify(oldData.receipts[i])!==JSON.stringify(newData.receipts[i])){
   deny("historical external receipt rewritten");
  }
 }
}
class DurableExternalRecoveryReceiptArchive{
 constructor(filename,archiveId,forensicFile,recoveryFile){
  this.archiveId=archiveId;this.genesisDigest=genesis(archiveId);
  this.filename=safeFile(filename);
  this.forensicFile=safeFile(forensicFile,true);
  this.recoveryFile=safeFile(recoveryFile,true);
  if(new Set([this.filename,this.forensicFile,this.recoveryFile]).size!==3){
   deny("receipt and evidence SQLite files must be separate");
  }
  this.db=new DatabaseSync(this.filename,{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
   this.db.exec(`CREATE TABLE IF NOT EXISTS v214_head(
    id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
    forensic_file TEXT NOT NULL,recovery_file TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS v214_snapshots(
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
    evidence_digest TEXT NOT NULL UNIQUE,
    receipts_count INTEGER NOT NULL CHECK(receipts_count>0),
    evidence_json TEXT NOT NULL);`);
  }catch(e){this.db.close();throw e;}
 }
 close(){this.db.close();}
 head(){
  const h=this.db.prepare("SELECT * FROM v214_head WHERE id=1").get();
  if(!h)return null;
  if(h.archive_id!==this.archiveId||h.forensic_file!==this.forensicFile||
   h.recovery_file!==this.recoveryFile||!Number.isSafeInteger(h.sequence)||
   h.sequence<0||typeof h.digest!=="string"||!HEX.test(h.digest)){
   deny("invalid persisted receipt head");
  }
  return Object.freeze({sequence:h.sequence,digest:h.digest});
 }
 bootstrap(externalGenesis){
  digest(externalGenesis);if(externalGenesis!==this.genesisDigest)deny("external genesis mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v214_head").get().n!==0||
    this.db.prepare("SELECT COUNT(*) AS n FROM v214_snapshots").get().n!==0){
    deny("already bootstrapped or orphan snapshots");
   }
   this.db.prepare(`INSERT INTO v214_head
    (id,archive_id,forensic_file,recovery_file,sequence,digest)
    VALUES(1,?,?,?,0,?)`).run(this.archiveId,this.forensicFile,this.recoveryFile,externalGenesis);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"EXTERNAL_RECEIPT_ARCHIVE_INITIALIZED_ONLY",digest:externalGenesis});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 append(evidence,externalPrevious){
  digest(externalPrevious);
  const proof=validated(evidence,this.archiveId,this.forensicFile,this.recoveryFile);
  const evidenceHash=hash(Buffer.from(proof.bytes,"utf8"));
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const h=this.head();
   if(!h||h.digest!==externalPrevious)deny("stale external receipt archive predecessor");
   if(h.sequence===Number.MAX_SAFE_INTEGER)deny("sequence exhausted");
   if(h.sequence){
    const row=this.db.prepare("SELECT evidence_json FROM v214_snapshots WHERE sequence=?").get(h.sequence);
    if(!row)deny("missing former external receipt snapshot");
    let prior;try{prior=JSON.parse(row.evidence_json);}catch{deny("invalid former receipt snapshot");}
    extendsHistory(prior,proof.v);
   }
   const sequence=h.sequence+1;
   const next=entryDigest(sequence,h.digest,evidenceHash,proof.report.receiptsChecked);
   this.db.prepare(`INSERT INTO v214_snapshots
    (sequence,previous_digest,digest,evidence_digest,receipts_count,evidence_json)
    VALUES(?,?,?,?,?,?)`).run(sequence,h.digest,next,evidenceHash,
    proof.report.receiptsChecked,proof.bytes);
   if(this.db.prepare(`UPDATE v214_head SET sequence=?,digest=?
    WHERE id=1 AND sequence=? AND digest=?`)
    .run(sequence,next,h.sequence,h.digest).changes!==1)deny("receipt CAS conflict");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_EXTERNAL_RECEIPTS_ONLY",sequence,digest:next,
    receiptsChecked:proof.report.receiptsChecked,signaturesChecked:proof.report.signaturesChecked});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead){
  digest(externalHead);
  this.db.exec("BEGIN");
  try{
   const integrity=this.db.prepare("PRAGMA integrity_check").all();
   if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite receipt integrity failure");
   const heads=this.db.prepare("SELECT * FROM v214_head").all();
   if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==this.archiveId||
    heads[0].forensic_file!==this.forensicFile||heads[0].recovery_file!==this.recoveryFile||
    heads[0].digest!==externalHead||!Number.isSafeInteger(heads[0].sequence)||
    heads[0].sequence<0)deny("external receipt archive head mismatch");
   const rows=this.db.prepare("SELECT * FROM v214_snapshots ORDER BY sequence").all();
   if(rows.length!==heads[0].sequence)deny("missing or surplus external receipt snapshots");
   let prior=this.genesisDigest,previous=null,count=0,signatures=0;
   for(let i=0;i<rows.length;i++){
    const row=rows[i];
    if(row.sequence!==i+1||row.previous_digest!==prior||
     typeof row.evidence_json!=="string"||
     hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
     row.digest!==entryDigest(row.sequence,prior,row.evidence_digest,row.receipts_count)){
     deny("historical external receipt chain corrupted");
    }
    let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable receipt snapshot");}
    const proof=validated(raw,this.archiveId,this.forensicFile,this.recoveryFile);
    if(proof.bytes!==row.evidence_json||
     proof.report.receiptsChecked!==row.receipts_count)deny("persisted receipt evidence mismatch");
    if(previous)extendsHistory(previous,proof.v);
    previous=proof.v;prior=row.digest;count=proof.report.receiptsChecked;
    signatures=proof.report.signaturesChecked;
   }
   if(prior!==heads[0].digest)deny("external receipt archive chain/head mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INDEPENDENT_HISTORICAL_EXTERNAL_RECEIPT_AUDIT_ONLY",
    snapshotsChecked:rows.length,digest:prior,receiptsChecked:count,signaturesChecked:signatures});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
}
module.exports={DOMAIN,genesis,entryDigest,DurableExternalRecoveryReceiptArchive};
