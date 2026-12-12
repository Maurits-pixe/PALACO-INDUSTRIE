"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v204-durable-forensic-audit-archive");
const {verifyForensicAuditReceipts,auditDigest}=require("./v203-independent-forensic-audit-receipts");

const DOMAIN="PALACO-INDUSTRIE/v205/independent-forensic-archive-handoff/1";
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
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid archive witness public key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid archive witness public key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("noncanonical archive witness key");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid forensic witness signature");
 const bytes=Buffer.from(value,"base64");
 if(bytes.length!==64||bytes.toString("base64")!==value)deny("noncanonical forensic witness signature");
 return bytes;
}
function witnesses(pins){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned archive witnesses required");
 const map=new Map(),fingerprints=new Set();
 for(const p of pins){
  exact(p,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!ID.test(p.id)||map.has(p.id))deny("duplicate archive witness identity");
  const parsed=key(p.publicKeyPem),fp=sha(parsed.export({type:"spki",format:"der"}));
  if(fingerprints.has(fp))deny("independent archive witness keys reused");
  map.set(p.id,parsed);fingerprints.add(fp);
 }
 return map;
}
function checkpointGenesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid forensic archive identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function checkpointPayload(record){
 exact(record,["domain","archiveId","sequence","archiveDigest","previousCheckpointDigest",
  "auditTip","auditEntriesChecked","reportDigest"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<1||
  !Number.isSafeInteger(record.auditEntriesChecked)||record.auditEntriesChecked<1){
  deny("invalid forensic checkpoint identity or counts");
 }
 digest(record.archiveDigest);digest(record.previousCheckpointDigest);
 digest(record.auditTip);digest(record.reportDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",record.archiveId,record.sequence,
  record.archiveDigest,record.previousCheckpointDigest,record.auditTip,
  record.auditEntriesChecked,record.reportDigest]),"utf8");
}
function checkpointDigest(checkpoint){
 exact(checkpoint,["record","signatures"]);
 const body=checkpointPayload(checkpoint.record);
 if(!Array.isArray(checkpoint.signatures)||checkpoint.signatures.length!==2){
  deny("two checkpoint witness signatures required");
 }
 const signs=checkpoint.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid checkpoint witness ID");
  sig(s.signature);return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(signs[0][0]===signs[1][0])deny("duplicate checkpoint signature identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"SIGNED",body.toString("base64"),signs]),"utf8"));
}
function verifyCheckpointChain(checkpoints,archiveId,pins,externalTip){
 digest(externalTip);
 const trust=witnesses(pins);
 if(!Array.isArray(checkpoints)||!checkpoints.length||checkpoints.length>10000){
  deny("signed forensic checkpoints required");
 }
 let previous=checkpointGenesis(archiveId),lastSequence=0;
 for(const cp of checkpoints){
  const body=checkpointPayload(cp.record),current=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence<=lastSequence||
   cp.record.previousCheckpointDigest!==previous){
   deny("forensic checkpoint replay, rollback or fork");
  }
  const seen=new Set();
  for(const s of cp.signatures){
   if(seen.has(s.witnessId)||!trust.has(s.witnessId))deny("untrusted checkpoint witness");
   seen.add(s.witnessId);
   if(!verify(null,body,trust.get(s.witnessId),sig(s.signature))){
    deny("forensic checkpoint signature mismatch");
   }
  }
  previous=current;lastSequence=cp.record.sequence;
 }
 if(previous!==externalTip)deny("external forensic checkpoint tip mismatch");
 return Object.freeze({verdict:"INDEPENDENT_FORENSIC_ARCHIVE_CHECKPOINTS_ONLY",
  checkpointsChecked:checkpoints.length,sequence:lastSequence,digest:previous});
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
function verifyArchiveHandoff(filename,archiveId,recoveryFile,checkpoints,pins,
 externalCheckpointTip,externalArchiveHead){
 const signed=verifyCheckpointChain(checkpoints,archiveId,pins,externalCheckpointTip);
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
  for(const cp of checkpoints){
   const state=states.get(cp.record.sequence);
   if(!state||cp.record.archiveDigest!==state.archiveDigest||
    cp.record.auditTip!==state.auditTip||
    cp.record.auditEntriesChecked!==state.auditEntriesChecked||
    cp.record.reportDigest!==state.reportDigest){
    deny("signed forensic checkpoint contradicts historical audit evidence");
   }
  }
  const terminal=checkpoints[checkpoints.length-1].record;
  if(terminal.sequence!==rows.length||terminal.archiveDigest!==previousDigest){
   deny("missing signed terminal forensic archive checkpoint");
  }
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"INDEPENDENT_FORENSIC_ARCHIVE_HANDOFF_ONLY",
   snapshotsChecked:rows.length,checkpointsChecked:signed.checkpointsChecked,
   finalAuditEntriesChecked:states.get(rows.length).auditEntriesChecked,
   finalReportDigest:states.get(rows.length).reportDigest,
   archiveDigest:previousDigest,checkpointDigest:signed.digest});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
module.exports={DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest,
 verifyCheckpointChain,verifyArchiveHandoff};
