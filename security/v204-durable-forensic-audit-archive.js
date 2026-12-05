"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyForensicAuditReceipts,auditDigest}=require("./v203-independent-forensic-audit-receipts");

const DOMAIN="PALACO-INDUSTRIE/v204/durable-forensic-audit-receipts/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function hash(value){return createHash("sha256").update(value).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external forensic archive digest");}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid forensic archive ID");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function entryDigest(sequence,prior,evidenceDigest,auditCount){
 if(!Number.isSafeInteger(sequence)||sequence<1||!Number.isSafeInteger(auditCount)||auditCount<1){
  deny("invalid forensic archive sequence");
 }
 digest(prior);digest(evidenceDigest);
 return hash(Buffer.from(JSON.stringify([DOMAIN,"SNAPSHOT",sequence,prior,evidenceDigest,auditCount]),"utf8"));
}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid forensic archive evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("forensic archive accessor forbidden");
 }
}
const FIELDS=["archiveId","recoveryFile","handoffs","history","initialWitnessPins",
 "rosterTip","handoffTip","archiveHead","auditEntries","auditorPins","auditTip"];
function strictPath(file,existing){
 if(typeof file!=="string"||!path.isAbsolute(file))deny("absolute database path required");
 const dir=path.dirname(file),real=fs.realpathSync.native(dir);
 if(real!==dir)deny("noncanonical database directory");
 const parent=fs.lstatSync(dir);
 if(!parent.isDirectory()||parent.isSymbolicLink())deny("unsafe database directory");
 try{
  const stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink())deny("unsafe database file");
 }catch(error){if(error.code!=="ENOENT"||existing)throw error;}
 return file;
}
function canonicalEvidence(value,recoveryFile){
 exact(value,FIELDS);
 let bytes;
 try{bytes=JSON.stringify(value);}catch{deny("unserializable audit evidence");}
 if(typeof bytes!=="string"||Buffer.byteLength(bytes,"utf8")>4000000){
  deny("oversized or invalid audit evidence");
 }
 let parsed;try{parsed=JSON.parse(bytes);}catch{deny("invalid audit evidence JSON");}
 exact(parsed,FIELDS);
 if(parsed.recoveryFile!==recoveryFile)deny("forensic source database switched");
 const result=verifyForensicAuditReceipts(parsed.recoveryFile,parsed.archiveId,
  parsed.handoffs,parsed.history,parsed.initialWitnessPins,parsed.rosterTip,
  parsed.handoffTip,parsed.archiveHead,parsed.auditEntries,parsed.auditorPins,
  parsed.auditTip);
 return {bytes,parsed,result};
}
function extend(before,after){
 if(before.archiveId!==after.archiveId||before.recoveryFile!==after.recoveryFile||
  JSON.stringify(before.handoffs)!==JSON.stringify(after.handoffs)||
  JSON.stringify(before.history)!==JSON.stringify(after.history)||
  JSON.stringify(before.initialWitnessPins)!==JSON.stringify(after.initialWitnessPins)||
  before.rosterTip!==after.rosterTip||before.handoffTip!==after.handoffTip||
  before.archiveHead!==after.archiveHead||
  JSON.stringify(before.auditorPins)!==JSON.stringify(after.auditorPins)){
  deny("historic forensic root, witness or auditor substituted");
 }
 if(after.auditEntries.length<=before.auditEntries.length){
  deny("nonextending historical audit receipts");
 }
 for(let i=0;i<before.auditEntries.length;i++){
  if(JSON.stringify(before.auditEntries[i])!==JSON.stringify(after.auditEntries[i])){
   deny("historic forensic audit receipt overwritten");
  }
 }
 // The v203 signed predecessor chain links the new entries to the previous
 // independently signed last entry. Independent tips need not be trusted
 // merely because they appear in the stored snapshot.
 if(auditDigest(before.auditEntries.at(-1))!==
  after.auditEntries[before.auditEntries.length].record.previousAuditDigest){
  deny("forensic audit receipt predecessor discontinuity");
 }
}
/**
 * Single-node, local SQLite evidence snapshots with WAL/FULL durability.
 * The caller MUST independently authenticate every external trust anchor.
 * The database's own head() is never an independent trust anchor.
 */
class DurableForensicAuditArchive {
 constructor(filename,archiveId,recoveryFile){
  this.archiveId=archiveId;this.genesisDigest=genesis(archiveId);
  this.filename=strictPath(filename,false);
  this.recoveryFile=strictPath(recoveryFile,true);
  if(this.filename===this.recoveryFile)deny("source and audit archive must be separate");
  this.db=new DatabaseSync(this.filename,{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
   this.db.exec(`
    CREATE TABLE IF NOT EXISTS v204_head (
     id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
     recovery_file TEXT NOT NULL,sequence INTEGER NOT NULL CHECK(sequence>=0),
     digest TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS v204_snapshots (
     sequence INTEGER PRIMARY KEY CHECK(sequence>0),
     previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
     evidence_digest TEXT NOT NULL UNIQUE,audit_count INTEGER NOT NULL CHECK(audit_count>0),
     evidence_json TEXT NOT NULL
    );
   `);
  }catch(error){this.db.close();throw error;}
 }
 close(){this.db.close();}
 head(){
  const row=this.db.prepare("SELECT * FROM v204_head WHERE id=1").get();
  if(!row)return null;
  if(row.archive_id!==this.archiveId||row.recovery_file!==this.recoveryFile||
   !Number.isSafeInteger(row.sequence)||row.sequence<0||
   typeof row.digest!=="string"||!HEX.test(row.digest)){
   deny("forensic archive head identity mismatch");
  }
  return Object.freeze({sequence:row.sequence,digest:row.digest});
 }
 bootstrap(externalGenesis){
  digest(externalGenesis);
  if(externalGenesis!==this.genesisDigest)deny("forensic archive genesis anchor mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v204_head").get().n!==0||
    this.db.prepare("SELECT COUNT(*) AS n FROM v204_snapshots").get().n!==0){
    deny("forensic archive already bootstrapped or orphaned records");
   }
   this.db.prepare(`INSERT INTO v204_head
    (id,archive_id,recovery_file,sequence,digest) VALUES(1,?,?,0,?)`)
    .run(this.archiveId,this.recoveryFile,this.genesisDigest);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"FORENSIC_AUDIT_ARCHIVE_INITIALIZED_ONLY",digest:externalGenesis});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 append(evidence,externalPreviousHead){
  digest(externalPreviousHead);
  const proof=canonicalEvidence(evidence,this.recoveryFile);
  if(proof.parsed.archiveId!==this.archiveId)deny("forensic archive identity substitution");
  const evidenceHash=hash(Buffer.from(proof.bytes,"utf8"));
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const head=this.head();
   if(!head||head.digest!==externalPreviousHead)deny("stale or unauthenticated forensic archive predecessor");
   if(head.sequence===Number.MAX_SAFE_INTEGER)deny("forensic sequence exhausted");
   if(head.sequence>0){
    const previous=this.db.prepare("SELECT evidence_json FROM v204_snapshots WHERE sequence=?")
     .get(head.sequence);
    if(!previous)deny("missing previous signed audit snapshot");
    extend(JSON.parse(previous.evidence_json),proof.parsed);
   }
   const sequence=head.sequence+1;
   const next=entryDigest(sequence,head.digest,evidenceHash,proof.result.auditEntriesChecked);
   this.db.prepare(`INSERT INTO v204_snapshots
    (sequence,previous_digest,digest,evidence_digest,audit_count,evidence_json)
    VALUES(?,?,?,?,?,?)`).run(sequence,head.digest,next,evidenceHash,
    proof.result.auditEntriesChecked,proof.bytes);
   const written=this.db.prepare(`UPDATE v204_head SET sequence=?,digest=?
    WHERE id=1 AND sequence=? AND digest=?`)
    .run(sequence,next,head.sequence,head.digest);
   if(written.changes!==1)deny("forensic archive compare-and-swap failed");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_FORENSIC_AUDIT_RECEIPTS_ONLY",
    sequence,digest:next,auditEntriesChecked:proof.result.auditEntriesChecked,
    auditorReceiptsChecked:proof.result.auditorReceiptsChecked});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalArchiveHead){
  digest(externalArchiveHead);
  this.db.exec("BEGIN");
  try{
   const integrity=this.db.prepare("PRAGMA integrity_check").all();
   if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
    deny("SQLite forensic receipt integrity failure");
   }
   const heads=this.db.prepare("SELECT * FROM v204_head").all();
   if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==this.archiveId||
    heads[0].recovery_file!==this.recoveryFile||heads[0].digest!==externalArchiveHead){
    deny("independently authenticated forensic archive head mismatch");
   }
   const rows=this.db.prepare("SELECT * FROM v204_snapshots ORDER BY sequence ASC").all();
   if(rows.length!==heads[0].sequence)deny("missing or surplus signed forensic audit snapshots");
   let prior=this.genesisDigest,previous=null,audits=0,receipts=0;
   for(let i=0;i<rows.length;i++){
    const row=rows[i];
    if(row.sequence!==i+1||row.previous_digest!==prior||
     typeof row.evidence_json!=="string"||
     hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
     entryDigest(row.sequence,prior,row.evidence_digest,row.audit_count)!==row.digest){
     deny("forensic receipt archive hash chain corrupted");
    }
    let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable forensic receipt snapshot");}
    const proof=canonicalEvidence(raw,this.recoveryFile);
    if(proof.bytes!==row.evidence_json||proof.parsed.archiveId!==this.archiveId||
     proof.result.auditEntriesChecked!==row.audit_count){
     deny("forensic audit snapshot replaced");
    }
    if(previous)extend(previous,proof.parsed);
    prior=row.digest;previous=proof.parsed;
    audits=proof.result.auditEntriesChecked;receipts=proof.result.auditorReceiptsChecked;
   }
   if(prior!==heads[0].digest)deny("forensic archive terminal chain mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INDEPENDENT_DURABLE_FORENSIC_AUDIT_ONLY",
    snapshotsChecked:rows.length,auditEntriesChecked:audits,
    auditorReceiptsChecked:receipts,digest:prior});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
}
module.exports={DOMAIN,genesis,entryDigest,DurableForensicAuditArchive};
