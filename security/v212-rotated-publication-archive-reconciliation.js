"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v209-durable-forensic-publication-archive");
const {verifyForensicPublications,publicationDigest}=require("./v208-independent-forensic-publication");
const {verifyHistoricalHandoffs}=require("./v211-historical-publication-checkpoint-witness");

const DOMAIN="PALACO-INDUSTRIE/v212/rotated-publication-archive-reconciliation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function sha(input){return createHash("sha256").update(input).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid independent publication checkpoint digest");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid publication checkpoint evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("publication checkpoint accessor forbidden");
 }
}
function filePath(file){
 if(typeof file!=="string"||!path.isAbsolute(file))deny("absolute database filename required");
 const directory=path.dirname(file);
 if(fs.realpathSync.native(directory)!==directory)deny("noncanonical database directory");
 const parent=fs.lstatSync(directory),stat=fs.lstatSync(file);
 if(!parent.isDirectory()||parent.isSymbolicLink()||!stat.isFile()||stat.isSymbolicLink()){
  deny("unsafe forensic publication database");
 }
 return file;
}
function verifiedSnapshot(raw,archiveId,forensicFile,recoveryFile){
 exact(raw,["archiveId","forensicFile","recoveryFile","handoffs","history",
  "initialWitnessPins","rosterTip","handoffTip","archiveHead",
  "publications","publisherPins","publicationTip"]);
 if(raw.archiveId!==archiveId||raw.forensicFile!==forensicFile||
  raw.recoveryFile!==recoveryFile)deny("substituted publication source database");
 return verifyForensicPublications(raw.forensicFile,raw.archiveId,
  raw.recoveryFile,raw.handoffs,raw.history,raw.initialWitnessPins,
  raw.rosterTip,raw.handoffTip,raw.archiveHead,
  raw.publications,raw.publisherPins,raw.publicationTip);
}
function immutableExtension(before,after){
 for(const field of ["archiveId","forensicFile","recoveryFile","handoffs","history",
  "initialWitnessPins","rosterTip","handoffTip","archiveHead","publisherPins"]){
  if(JSON.stringify(before[field])!==JSON.stringify(after[field])){
   deny("historical forensic publication root or publisher substituted");
  }
 }
 if(!Array.isArray(before.publications)||!Array.isArray(after.publications)||
  after.publications.length<=before.publications.length){
  deny("historical publication not strictly extended");
 }
 for(let i=0;i<before.publications.length;i++){
  if(JSON.stringify(before.publications[i])!==JSON.stringify(after.publications[i])){
   deny("historical signed publication overwritten");
  }
 }
 if(after.publications[before.publications.length].record.previousPublicationDigest!==
    publicationDigest(before.publications.at(-1))){
  deny("historical publication receipt predecessor mismatch");
 }
}
/**
 * Independently authenticates signed checkpoints and replays ALL original
 * v209 snapshots, v208 signatures, and v207->v199 evidence, read-only.
 * Initial witness pins & all terminal hashes must be authenticated off-host.
 */
function verifyRotatedPublicationArchive(filename,archiveId,forensicFile,recoveryFile,
 handoffs,history,initialPins,externalRosterTip,externalCheckpointTip,externalArchiveHead){
 const signed=verifyHistoricalHandoffs(handoffs,history,archiveId,
  initialPins,externalRosterTip,externalCheckpointTip);
 digest(externalArchiveHead);
 const archive=new DatabaseSync(filePath(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
  archive.exec("BEGIN");begun=true;
  const integrity=archive.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
   deny("SQLite publication handoff integrity failure");
  }
  const heads=archive.prepare("SELECT * FROM v209_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||
   heads[0].forensic_file!==filePath(forensicFile)||
   heads[0].recovery_file!==filePath(recoveryFile)||
   !Number.isSafeInteger(heads[0].sequence)||heads[0].sequence<0){
   deny("publication archive identity or database binding invalid");
  }
  const rows=archive.prepare("SELECT * FROM v209_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence){
   deny("missing or surplus signed forensic publication snapshots");
  }
  let previousDigest=genesis(archiveId),last=null;
  const states=new Map();
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==previousDigest||
    typeof row.evidence_json!=="string"||
    sha(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
    row.digest!==entryDigest(row.sequence,previousDigest,row.evidence_digest,
     row.publication_count)){
    deny("forensic publication archive SHA-256 chain corrupted");
   }
   let raw;try{raw=JSON.parse(row.evidence_json);}catch{
    deny("unreadable historical forensic publication evidence");
   }
   if(JSON.stringify(raw)!==row.evidence_json||
    Buffer.byteLength(row.evidence_json,"utf8")>4000000){
    deny("noncanonical or oversized historical publication evidence");
   }
   const proof=verifiedSnapshot(raw,archiveId,forensicFile,recoveryFile);
   if(proof.publicationsChecked!==row.publication_count){
    deny("persisted forensic publication count mismatch");
   }
   if(last)immutableExtension(last,raw);
   previousDigest=row.digest;last=raw;
   states.set(row.sequence,{archiveDigest:row.digest,
    publicationTip:proof.publicationDigest,
    publicationsChecked:proof.publicationsChecked,
    reportDigest:proof.reportDigest,
    forensicArchiveDigest:proof.archiveDigest});
  }
  if(heads[0].digest!==previousDigest||externalArchiveHead!==previousDigest){
   deny("externally authenticated publication archive head mismatch");
  }
  for(const record of signed.records){
   const state=states.get(record.sequence);
   if(!state||record.archiveDigest!==state.archiveDigest||
    record.publicationTip!==state.publicationTip||
    record.publicationsChecked!==state.publicationsChecked||
    record.reportDigest!==state.reportDigest||
    record.forensicArchiveDigest!==state.forensicArchiveDigest){
    deny("signed publication checkpoint contradicts historical archive evidence");
   }
  }
  const terminal=signed.records[signed.records.length-1];
  if(terminal.sequence!==rows.length||terminal.archiveDigest!==previousDigest){
   deny("missing signed terminal forensic publication checkpoint");
  }
  archive.exec("COMMIT");begun=false;
  const final=states.get(rows.length);
  return Object.freeze({verdict:"ROTATED_PUBLICATION_ARCHIVE_MATCH_ONLY",
   snapshotsChecked:rows.length,checkpointsChecked:signed.handoffsChecked,
   publicationsChecked:final.publicationsChecked,
   reportDigest:final.reportDigest,archiveDigest:previousDigest,
   checkpointDigest:signed.checkpointDigest,
   rosterDigest:signed.rosterDigest});
 }finally{
  if(begun){try{archive.exec("ROLLBACK");}catch{}}
  archive.close();
 }
}
module.exports={DOMAIN,verifyRotatedPublicationArchive};
