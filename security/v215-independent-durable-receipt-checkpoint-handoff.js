"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v214-durable-external-recovery-receipt-archive");
const {verifyHistoricalExternalReceipts}=require("./v213-independent-rotated-publication-receipts");
const DOMAIN="PALACO-INDUSTRIE/v215/independent-durable-receipt-checkpoint-handoff/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid externally anchored checkpoint digest");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid checkpoint shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("checkpoint accessors forbidden");
 }
}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid witness key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid witness key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("noncanonical Ed25519 witness key");
 return k;
}
function sig(raw){
 if(typeof raw!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(raw))deny("invalid checkpoint signature encoding");
 const b=Buffer.from(raw,"base64");
 if(b.length!==64||b.toString("base64")!==raw)deny("noncanonical checkpoint signature");
 return b;
}
function fingerprint(k){return sha(k.export({type:"spki",format:"der"}));}
function independentWitnesses(pins,forbidden=[]){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned archive witnesses required");
 const blocked=new Set(forbidden),seen=new Set(),out=new Map();
 for(const p of pins){
  exact(p,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!ID.test(p.id)||out.has(p.id))deny("duplicate archive witness identity");
  const k=key(p.publicKeyPem),fp=fingerprint(k);
  if(seen.has(fp)||blocked.has(fp))deny("archive witness key reused or not independent");
  seen.add(fp);out.set(p.id,k);
 }
 return out;
}
function checkpointGenesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return sha(JSON.stringify([DOMAIN,"GENESIS",archiveId]));
}
function checkpointPayload(record){
 exact(record,["domain","archiveId","sequence","archiveDigest","previousCheckpointDigest",
  "evidenceDigest","externalReceiptTip","receiptsChecked","signaturesChecked"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<1||
  !Number.isSafeInteger(record.receiptsChecked)||record.receiptsChecked<1||
  !Number.isSafeInteger(record.signaturesChecked)||
  record.signaturesChecked!==record.receiptsChecked*2)deny("invalid archive checkpoint counts");
 for(const n of ["archiveDigest","previousCheckpointDigest","evidenceDigest","externalReceiptTip"]){
  digest(record[n]);
 }
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",record.archiveId,record.sequence,
  record.archiveDigest,record.previousCheckpointDigest,record.evidenceDigest,
  record.externalReceiptTip,record.receiptsChecked,record.signaturesChecked]),"utf8");
}
function checkpointDigest(cp){
 exact(cp,["record","signatures"]);
 const body=checkpointPayload(cp.record);
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two checkpoint signatures required");
 const signs=cp.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid checkpoint signer");
  sig(s.signature);return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 if(signs[0][0]===signs[1][0])deny("duplicate checkpoint signer");
 return sha(JSON.stringify([DOMAIN,"SIGNED",body.toString("base64"),signs]));
}
function verifyCheckpointChain(checkpoints,archiveId,pins,externalTip,forbidden=[]){
 digest(externalTip);
 const trust=independentWitnesses(pins,forbidden);
 if(!Array.isArray(checkpoints)||!checkpoints.length||checkpoints.length>10000){
  deny("signed historical archive checkpoints required");
 }
 let prior=checkpointGenesis(archiveId);
 for(let i=0;i<checkpoints.length;i++){
  const cp=checkpoints[i],bytes=checkpointPayload(cp.record);
  const next=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence!==i+1||
   cp.record.previousCheckpointDigest!==prior)deny("checkpoint replay, gap, rollback or fork");
  const seen=new Set();
  for(const s of cp.signatures){
   if(seen.has(s.witnessId)||!trust.has(s.witnessId))deny("untrusted archive checkpoint witness");
   seen.add(s.witnessId);
   if(!verify(null,bytes,trust.get(s.witnessId),sig(s.signature))){
    deny("archive checkpoint signature mismatch");
   }
  }
  prior=next;
 }
 if(prior!==externalTip)deny("independently anchored checkpoint tip mismatch");
 return Object.freeze({verdict:"INDEPENDENT_DURABLE_RECEIPT_CHECKPOINTS_ONLY",
  checkpointsChecked:checkpoints.length,digest:prior});
}
function filePath(file){
 if(typeof file!=="string"||!path.isAbsolute(file))deny("absolute database filename required");
 const parent=path.dirname(file),stat=fs.lstatSync(file),dir=fs.lstatSync(parent);
 if(fs.realpathSync.native(parent)!==parent||!dir.isDirectory()||dir.isSymbolicLink()||
  !stat.isFile()||stat.isSymbolicLink())deny("unsafe receipt archive path");
 return file;
}
function verifiedEvidence(v,archiveId,forensicFile,recoveryFile){
 exact(v,["filename","archiveId","forensicFile","recoveryFile","handoffs","history",
  "initialPins","externalRosterTip","externalCheckpointTip","externalArchiveHead",
  "receipts","recipientPins","externalReceiptTip"]);
 if(v.archiveId!==archiveId||v.forensicFile!==forensicFile||
  v.recoveryFile!==recoveryFile)deny("substituted historical receipt evidence");
 return verifyHistoricalExternalReceipts(v.filename,v.archiveId,v.forensicFile,
  v.recoveryFile,v.handoffs,v.history,v.initialPins,v.externalRosterTip,
  v.externalCheckpointTip,v.externalArchiveHead,v.receipts,v.recipientPins,
  v.externalReceiptTip);
}
function immutableExtension(previous,current){
 for(const field of ["filename","archiveId","forensicFile","recoveryFile","handoffs","history",
  "initialPins","externalRosterTip","externalCheckpointTip","externalArchiveHead","recipientPins"]){
  if(JSON.stringify(previous[field])!==JSON.stringify(current[field])){
   deny("historical external receipt trust anchor rewritten");
  }
 }
 if(!Array.isArray(previous.receipts)||!Array.isArray(current.receipts)||
  current.receipts.length<=previous.receipts.length)deny("historical receipts not strictly extended");
 for(let i=0;i<previous.receipts.length;i++){
  if(JSON.stringify(previous.receipts[i])!==JSON.stringify(current.receipts[i])){
   deny("historical signed receipt rewritten");
  }
 }
}
function forbiddenKeys(v){
 const pins=[...v.initialPins,...v.recipientPins];
 if(v.history&&Array.isArray(v.history.transitions)){
  for(const transition of v.history.transitions){
   if(Array.isArray(transition.newWitnesses))pins.push(...transition.newWitnesses);
  }
 }
 return pins.map(p=>fingerprint(key(p.publicKeyPem)));
}
/**
 * v215 is strictly read-only. Independent off-host pins AND TWO off-host
 * terminal digests are mandatory. Never derive them from this SQLite database.
 * This verifies cryptographic consistency, NOT actual network publication.
 */
function auditArchiveEvidence(filename,archiveId,forensicFile,recoveryFile,
 checkpoints,externalArchiveHead){
 digest(externalArchiveHead);
 const file=filePath(filename),forensic=filePath(forensicFile),recovery=filePath(recoveryFile);
 if(new Set([file,forensic,recovery]).size!==3)deny("receipt and evidence files must differ");
 const db=new DatabaseSync(file,{readOnly:true,timeout:3000});
 let begun=false;
 try{
  db.exec("BEGIN");begun=true;
  const integrity=db.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite receipt archive integrity failure");
  const heads=db.prepare("SELECT * FROM v214_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||
   heads[0].forensic_file!==forensic||heads[0].recovery_file!==recovery||
   !Number.isSafeInteger(heads[0].sequence)||heads[0].sequence<1){
   deny("durable receipt archive head or file binding invalid");
  }
  const rows=db.prepare("SELECT * FROM v214_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence||rows.length!==checkpoints?.length){
   deny("missing or surplus signed durable receipt snapshots or checkpoints");
  }
  let prior=genesis(archiveId),previous=null,final=null;
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==prior||
    typeof row.evidence_json!=="string"||
    sha(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
    row.digest!==entryDigest(row.sequence,prior,row.evidence_digest,row.receipts_count)){
    deny("durable external receipt archive historical SHA-256 chain corrupted");
   }
   if(Buffer.byteLength(row.evidence_json,"utf8")>4000000)deny("oversized historical receipt evidence");
   let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable historical receipt evidence");}
   if(JSON.stringify(raw)!==row.evidence_json)deny("noncanonical historical receipt evidence");
   const proof=verifiedEvidence(raw,archiveId,forensic,recovery);
   if(proof.receiptsChecked!==row.receipts_count)deny("historical receipt count mismatch");
   if(previous)immutableExtension(previous,raw);
   const cp=checkpoints[i];
   exact(cp,["record","signatures"]);
   checkpointPayload(cp.record);
   if(cp.record.sequence!==row.sequence||
    cp.record.archiveDigest!==row.digest||cp.record.evidenceDigest!==row.evidence_digest||
    cp.record.externalReceiptTip!==proof.receiptDigest||
    cp.record.receiptsChecked!==proof.receiptsChecked||
    cp.record.signaturesChecked!==proof.signaturesChecked){
    deny("signed archive checkpoint contradicts historical receipts");
   }
   prior=row.digest;previous=raw;final=proof;
  }
  if(heads[0].digest!==prior||externalArchiveHead!==prior){
   deny("externally authenticated durable archive head mismatch");
  }
  const forbiddenFingerprints=forbiddenKeys(previous);
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"UNSIGNED_DURABLE_RECEIPT_ARCHIVE_EVIDENCE_MATCH_ONLY",
   snapshotsChecked:rows.length,receiptsChecked:final.receiptsChecked,
   signaturesChecked:final.signaturesChecked,archiveDigest:prior,
   forbiddenFingerprints:Object.freeze(forbiddenFingerprints)});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
function verifyArchiveHandoff(filename,archiveId,forensicFile,recoveryFile,
 checkpoints,witnessPins,externalCheckpointTip,externalArchiveHead){
 const archive=auditArchiveEvidence(filename,archiveId,forensicFile,recoveryFile,
  checkpoints,externalArchiveHead);
 const signed=verifyCheckpointChain(checkpoints,archiveId,witnessPins,
  externalCheckpointTip,archive.forbiddenFingerprints);
 return Object.freeze({verdict:"INDEPENDENT_DURABLE_EXTERNAL_RECEIPT_HANDOFF_ONLY",
  snapshotsChecked:archive.snapshotsChecked,checkpointsChecked:signed.checkpointsChecked,
  receiptsChecked:archive.receiptsChecked,signaturesChecked:archive.signaturesChecked,
  archiveDigest:archive.archiveDigest,checkpointDigest:signed.digest});
}
module.exports={DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest,
 verifyCheckpointChain,verifyArchiveHandoff,auditArchiveEvidence};
