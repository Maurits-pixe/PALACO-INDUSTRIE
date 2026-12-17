"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyForensicPublications,publicationDigest}=require("./v208-independent-forensic-publication");

const DOMAIN="PALACO-INDUSTRIE/v209/durable-independent-forensic-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
const FIELDS=["archiveId","forensicFile","recoveryFile","handoffs","history",
 "initialWitnessPins","rosterTip","handoffTip","archiveHead",
 "publications","publisherPins","publicationTip"];
function deny(message){throw new Error("DENY: "+message);}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid independently authenticated publication archive digest");}
function sha(data){return createHash("sha256").update(data).digest("hex");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid durable forensic publication evidence");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("publication archive accessor forbidden");
 }
}
function filePath(file,existing){
 if(typeof file!=="string"||!path.isAbsolute(file))deny("absolute canonical SQLite filename required");
 const parent=path.dirname(file);
 if(fs.realpathSync.native(parent)!==parent)deny("noncanonical publication archive directory");
 const directory=fs.lstatSync(parent);
 if(!directory.isDirectory()||directory.isSymbolicLink())deny("unsafe publication directory");
 try{
  const stat=fs.lstatSync(file);
  if(!stat.isFile()||stat.isSymbolicLink())deny("unsafe publication archive file");
 }catch(error){if(error.code!=="ENOENT"||existing)throw error;}
 return file;
}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid forensic archive identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function entryDigest(sequence,previous,evidenceHash,publicationCount){
 if(!Number.isSafeInteger(sequence)||sequence<1||
  !Number.isSafeInteger(publicationCount)||publicationCount<1)deny("invalid publication snapshot count");
 digest(previous);digest(evidenceHash);
 return sha(Buffer.from(JSON.stringify([DOMAIN,"SNAPSHOT",
  sequence,previous,evidenceHash,publicationCount]),"utf8"));
}
function validated(value,forensicFile,recoveryFile,archiveId){
 exact(value,FIELDS);
 let bytes;
 try{bytes=JSON.stringify(value);}catch{deny("unserializable forensic publication evidence");}
 if(typeof bytes!=="string"||Buffer.byteLength(bytes,"utf8")>4000000){
  deny("oversized forensic publication evidence");
 }
 let parsed;try{parsed=JSON.parse(bytes);}catch{deny("unreadable forensic publication evidence");}
 exact(parsed,FIELDS);
 if(parsed.archiveId!==archiveId||parsed.forensicFile!==forensicFile||
  parsed.recoveryFile!==recoveryFile){
  deny("forensic publication evidence source or archive substituted");
 }
 const report=verifyForensicPublications(parsed.forensicFile,parsed.archiveId,
  parsed.recoveryFile,parsed.handoffs,parsed.history,parsed.initialWitnessPins,
  parsed.rosterTip,parsed.handoffTip,parsed.archiveHead,parsed.publications,
  parsed.publisherPins,parsed.publicationTip);
 return {bytes,parsed,report};
}
function extendsHistory(oldData,newData){
 for(const field of ["archiveId","forensicFile","recoveryFile","handoffs","history",
  "initialWitnessPins","rosterTip","handoffTip","archiveHead","publisherPins"]){
  if(JSON.stringify(oldData[field])!==JSON.stringify(newData[field])){
   deny("historical forensic trust, sources or publisher roster rewritten");
  }
 }
 if(!Array.isArray(oldData.publications)||!Array.isArray(newData.publications)||
  newData.publications.length<=oldData.publications.length){
  deny("signed publication history not strictly extended");
 }
 for(let i=0;i<oldData.publications.length;i++){
  if(JSON.stringify(oldData.publications[i])!==JSON.stringify(newData.publications[i])){
   deny("historical signed forensic publication rewritten");
  }
 }
 if(newData.publications[oldData.publications.length].record.previousPublicationDigest!==
    publicationDigest(oldData.publications.at(-1))){
  deny("signed forensic publication predecessor broken");
 }
}
/**
 * Local evidence persistence only: WAL/FULL, immediate transactions and CAS.
 * OFF-HOST authenticated input anchors remain mandatory. No network publisher.
 */
class DurableForensicPublicationArchive {
 constructor(filename,archiveId,forensicFile,recoveryFile){
  this.archiveId=archiveId;this.genesisDigest=genesis(archiveId);
  this.filename=filePath(filename,false);
  this.forensicFile=filePath(forensicFile,true);
  this.recoveryFile=filePath(recoveryFile,true);
  if(new Set([this.filename,this.forensicFile,this.recoveryFile]).size!==3){
   deny("forensic publication and recovery SQLite files must be separate");
  }
  this.db=new DatabaseSync(this.filename,{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
   this.db.exec(`
    CREATE TABLE IF NOT EXISTS v209_head(
     id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
     forensic_file TEXT NOT NULL,recovery_file TEXT NOT NULL,
     sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS v209_snapshots(
     sequence INTEGER PRIMARY KEY CHECK(sequence>0),
     previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
     evidence_digest TEXT NOT NULL UNIQUE,
     publication_count INTEGER NOT NULL CHECK(publication_count>0),
     evidence_json TEXT NOT NULL
    );`);
  }catch(error){this.db.close();throw error;}
 }
 close(){this.db.close();}
 head(){
  const row=this.db.prepare("SELECT * FROM v209_head WHERE id=1").get();
  if(!row)return null;
  if(row.archive_id!==this.archiveId||row.forensic_file!==this.forensicFile||
   row.recovery_file!==this.recoveryFile||
   !Number.isSafeInteger(row.sequence)||row.sequence<0||
   typeof row.digest!=="string"||!HEX.test(row.digest)){
   deny("forensic publication archive head invalid");
  }
  // This is a local head ONLY, never an externally authenticated anchor.
  return Object.freeze({sequence:row.sequence,digest:row.digest});
 }
 bootstrap(externalGenesis){
  digest(externalGenesis);
  if(externalGenesis!==this.genesisDigest)deny("external genesis anchor mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v209_head").get().n!==0||
    this.db.prepare("SELECT COUNT(*) AS n FROM v209_snapshots").get().n!==0){
    deny("publication archive already bootstrapped or orphan snapshots present");
   }
   this.db.prepare(`INSERT INTO v209_head
    (id,archive_id,forensic_file,recovery_file,sequence,digest)
    VALUES(1,?,?,?,0,?)`).run(this.archiveId,this.forensicFile,
     this.recoveryFile,this.genesisDigest);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"FORENSIC_PUBLICATION_ARCHIVE_INITIALIZED_ONLY",
    digest:externalGenesis});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 append(evidence,externalPreviousHead){
  digest(externalPreviousHead);
  const proof=validated(evidence,this.forensicFile,this.recoveryFile,this.archiveId);
  const evidenceHash=sha(Buffer.from(proof.bytes,"utf8"));
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const head=this.head();
   if(!head||head.digest!==externalPreviousHead){
    deny("stale or unauthenticated forensic publication predecessor");
   }
   if(head.sequence===Number.MAX_SAFE_INTEGER)deny("publication archive sequence exhausted");
   if(head.sequence>0){
    const row=this.db.prepare("SELECT evidence_json FROM v209_snapshots WHERE sequence=?")
     .get(head.sequence);
    if(!row)deny("missing former forensic publication snapshot");
    let prior;try{prior=JSON.parse(row.evidence_json);}catch{deny("unreadable predecessor snapshot");}
    extendsHistory(prior,proof.parsed);
   }
   const sequence=head.sequence+1;
   const next=entryDigest(sequence,head.digest,evidenceHash,proof.report.publicationsChecked);
   this.db.prepare(`INSERT INTO v209_snapshots
    (sequence,previous_digest,digest,evidence_digest,publication_count,evidence_json)
    VALUES(?,?,?,?,?,?)`).run(sequence,head.digest,next,evidenceHash,
     proof.report.publicationsChecked,proof.bytes);
   const updated=this.db.prepare(`UPDATE v209_head SET sequence=?,digest=?
    WHERE id=1 AND sequence=? AND digest=?`)
    .run(sequence,next,head.sequence,head.digest);
   if(updated.changes!==1)deny("forensic publication CAS conflict");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_FORENSIC_PUBLICATIONS_ONLY",
    sequence,digest:next,publicationsChecked:proof.report.publicationsChecked,
    signaturesChecked:proof.report.signaturesChecked});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalArchiveHead){
  digest(externalArchiveHead);
  this.db.exec("BEGIN");
  try{
   const integrity=this.db.prepare("PRAGMA integrity_check").all();
   if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
    deny("SQLite publication archive integrity failure");
   }
   const rowsHead=this.db.prepare("SELECT * FROM v209_head").all();
   if(rowsHead.length!==1||rowsHead[0].id!==1||
    rowsHead[0].archive_id!==this.archiveId||
    rowsHead[0].forensic_file!==this.forensicFile||
    rowsHead[0].recovery_file!==this.recoveryFile||
    rowsHead[0].digest!==externalArchiveHead){
    deny("external forensic publication archive head mismatch");
   }
   const rows=this.db.prepare("SELECT * FROM v209_snapshots ORDER BY sequence ASC").all();
   if(rows.length!==rowsHead[0].sequence)deny("missing or surplus signed publication snapshots");
   let prior=this.genesisDigest,last=null,publicationsChecked=0,signaturesChecked=0;
   for(let i=0;i<rows.length;i++){
    const row=rows[i];
    if(row.sequence!==i+1||row.previous_digest!==prior||
     typeof row.evidence_json!=="string"||
     sha(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
     row.digest!==entryDigest(row.sequence,prior,row.evidence_digest,row.publication_count)){
     deny("historical forensic publication snapshot chain corrupted");
    }
    let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable forensic publication snapshot");}
    const proof=validated(raw,this.forensicFile,this.recoveryFile,this.archiveId);
    if(proof.bytes!==row.evidence_json||
     proof.report.publicationsChecked!==row.publication_count){
     deny("historical publication count or original evidence bytes changed");
    }
    if(last)extendsHistory(last,proof.parsed);
    prior=row.digest;last=proof.parsed;
    publicationsChecked=proof.report.publicationsChecked;
    signaturesChecked=proof.report.signaturesChecked;
   }
   if(prior!==rowsHead[0].digest)deny("historical publication archive terminal mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INDEPENDENT_DURABLE_FORENSIC_PUBLICATION_AUDIT_ONLY",
    snapshotsChecked:rows.length,publicationsChecked,
    signaturesChecked,digest:prior});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
}
module.exports={DOMAIN,genesis,entryDigest,DurableForensicPublicationArchive};
