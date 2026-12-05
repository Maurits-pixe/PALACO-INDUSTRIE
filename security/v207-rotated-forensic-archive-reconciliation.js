"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v204-durable-forensic-audit-archive");
const {verifyForensicAuditReceipts,auditDigest}=require("./v203-independent-forensic-audit-receipts");
const {verifyHistoricalHandoffs}=require("./v206-historical-forensic-checkpoint-witness");

const DOMAIN="PALACO-INDUSTRIE/v207/rotated-forensic-archive-reconciliation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function sha(input){return createHash("sha256").update(input).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external forensic handoff digest");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid forensic handoff evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("forensic handoff accessor forbidden");
 }
}
function filePath(file){
 if(typeof file!=="string"||!path.isAbsolute(file))deny("absolute database filename required");
 const directory=path.dirname(file);
 if(fs.realpathSync.native(directory)!==directory)deny("noncanonical database directory");
 const parent=fs.lstatSync(directory),stat=fs.lstatSync(file);
 if(!parent.isDirectory()||parent.isSymbolicLink()||!stat.isFile()||stat.isSymbolicLink()){
  deny("unsafe forensic database file");
 }
 return file;
}
function validatedEvidence(raw,recoveryFile,archiveId){
 exact(raw,["archiveId","recoveryFile","handoffs","history","initialWitnessPins",
  "rosterTip","handoffTip","archiveHead","auditEntries","auditorPins","auditTip"]);
 if(raw.archiveId!==archiveId||raw.recoveryFile!==recoveryFile){
  deny("forensic recovery source or archive identity substitution");
 }
 const checked=verifyForensicAuditReceipts(raw.recoveryFile,raw.archiveId,
  raw.handoffs,raw.history,raw.initialWitnessPins,raw.rosterTip,raw.handoffTip,
  raw.archiveHead,raw.auditEntries,raw.auditorPins,raw.auditTip);
 return checked;
}
function verifyPrefix(previous,current){
 const fixed=["archiveId","recoveryFile","handoffs","history","initialWitnessPins",
  "rosterTip","handoffTip","archiveHead","auditorPins"];
 for(const k of fixed){
  if(JSON.stringify(previous[k])!==JSON.stringify(current[k])){
   deny("historical forensic trust configuration replaced");
  }
 }
 if(current.auditEntries.length<=previous.auditEntries.length){
  deny("forensic audit receipt history truncated or replayed");
 }
 for(let i=0;i<previous.auditEntries.length;i++){
  if(JSON.stringify(previous.auditEntries[i])!==JSON.stringify(current.auditEntries[i])){
   deny("historical signed auditor receipt rewritten");
  }
 }
 if(current.auditEntries[previous.auditEntries.length].record.previousAuditDigest!==
    auditDigest(previous.auditEntries.at(-1))){
  deny("audit receipt predecessor continuity broken");
 }
}
/**
 * Independently signed snapshot handoff. A recipient verifies the local v204
 * SQLite history using a read-only connection and independently pinned
 * Ed25519 witness keys plus off-host terminal hashes. Every v203 receipt is
 * reverified against a fresh v202 audit of the underlying v199 source.
 */
function verifyRotatedForensicArchive(filename,archiveId,recoveryFile,handoffs,history,
 initialPins,externalRosterTip,externalCheckpointTip,externalArchiveHead){
 const signed=verifyHistoricalHandoffs(handoffs,history,archiveId,
  initialPins,externalRosterTip,externalCheckpointTip);
 digest(externalArchiveHead);
 const db=new DatabaseSync(filePath(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
  db.exec("BEGIN");begun=true;
  const integrity=db.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
   deny("forensic SQLite integrity check failed");
  }
  const heads=db.prepare("SELECT * FROM v204_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||
   heads[0].recovery_file!==filePath(recoveryFile)||
   !Number.isSafeInteger(heads[0].sequence)||heads[0].sequence<0){
   deny("forensic archive identity or database binding invalid");
  }
  const rows=db.prepare("SELECT * FROM v204_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence)deny("missing or surplus forensic snapshots");
  let previousDigest=genesis(archiveId),lastEvidence=null;
  const states=new Map();
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==previousDigest||
    typeof row.evidence_json!=="string"||
    sha(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
    row.digest!==entryDigest(row.sequence,previousDigest,row.evidence_digest,row.audit_count)){
    deny("forensic audit archive SHA-256 chain corrupted");
   }
   let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable forensic snapshot evidence");}
   if(JSON.stringify(raw)!==row.evidence_json)deny("noncanonical forensic evidence serialization");
   const checked=validatedEvidence(raw,recoveryFile,archiveId);
   if(checked.auditEntriesChecked!==row.audit_count){
    deny("persisted forensic audit count mismatch");
   }
   if(lastEvidence)verifyPrefix(lastEvidence,raw);
   previousDigest=row.digest;lastEvidence=raw;
   states.set(row.sequence,{archiveDigest:row.digest,
    auditTip:checked.auditDigest,auditEntriesChecked:checked.auditEntriesChecked,
    reportDigest:checked.reportDigest});
  }
  if(heads[0].digest!==previousDigest||externalArchiveHead!==previousDigest){
   deny("externally authenticated forensic archive head mismatch");
  }
  for(const record of signed.records){
   const state=states.get(record.sequence);
   if(!state||record.archiveDigest!==state.archiveDigest||
    record.auditTip!==state.auditTip||
    record.auditEntriesChecked!==state.auditEntriesChecked||
    record.reportDigest!==state.reportDigest){
    deny("signed forensic checkpoint contradicts historical audit evidence");
   }
  }
  const terminal=signed.records[signed.records.length-1];
  if(terminal.sequence!==rows.length||terminal.archiveDigest!==previousDigest){
   deny("missing signed terminal forensic archive checkpoint");
  }
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"ROTATED_FORENSIC_ARCHIVE_MATCH_ONLY",
   snapshotsChecked:rows.length,checkpointsChecked:signed.handoffsChecked,
   finalAuditEntriesChecked:states.get(rows.length).auditEntriesChecked,
   finalReportDigest:states.get(rows.length).reportDigest,
   archiveDigest:previousDigest,checkpointDigest:signed.checkpointDigest,
   rosterDigest:signed.rosterDigest});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
module.exports={DOMAIN,verifyRotatedForensicArchive};
