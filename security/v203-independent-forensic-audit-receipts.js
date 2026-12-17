"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyRotatedArchiveRecovery}=require("./v202-rotated-witness-forensic-recovery");
const {verifyWitnessHistory}=require("./v201-historical-archive-witness-handoffs");

const DOMAIN="PALACO-INDUSTRIE/v203/independent-forensic-audit-attestation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid audit attestation shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("audit attestation accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid audit anchor digest");}
function pub(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid audit public key");
 let key;try{key=createPublicKey(pem);}catch{deny("invalid audit public key");}
 if(key.type!=="public"||key.asymmetricKeyType!=="ed25519"||
  key.export({type:"spki",format:"pem"}).toString()!==pem){
  deny("canonical Ed25519 audit public key required");
 }
 return key;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value)){
  deny("invalid audit receipt signature");
 }
 const bytes=Buffer.from(value,"base64");
 if(bytes.length!==64||bytes.toString("base64")!==value)deny("noncanonical audit receipt signature");
 return bytes;
}
function keyFp(key){return hash(key.export({type:"spki",format:"der"}));}
function reportDigest(report,archiveId){
 exact(report,["verdict","snapshotsChecked","handoffsChecked","receiptsChecked",
  "archiveDigest","rosterDigest","checkpointDigest","finalRecipientHeads"]);
 if(report.verdict!=="ROTATED_WITNESS_FORENSIC_MATCH_ONLY"||
  typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(report.snapshotsChecked)||report.snapshotsChecked<1||
  !Number.isSafeInteger(report.handoffsChecked)||report.handoffsChecked<1||
  !Number.isSafeInteger(report.receiptsChecked)||report.receiptsChecked<2){
  deny("invalid forensic report identity or counts");
 }
 digest(report.archiveDigest);digest(report.rosterDigest);digest(report.checkpointDigest);
 if(!Array.isArray(report.finalRecipientHeads)||report.finalRecipientHeads.length!==2){
  deny("exactly two final receipt heads required");
 }
 const heads=report.finalRecipientHeads.map(entry=>{
  exact(entry,["id","tip"]);
  if(typeof entry.id!=="string"||!ID.test(entry.id))deny("invalid forensic recipient");
  digest(entry.tip);return [entry.id,entry.tip];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(heads[0][0]===heads[1][0])deny("duplicate forensic recipient");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"REPORT",archiveId,
  report.snapshotsChecked,report.handoffsChecked,report.receiptsChecked,
  report.archiveDigest,report.rosterDigest,report.checkpointDigest,heads]),"utf8"));
}
function auditGenesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid audit archive ID");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function auditPayload(record){
 exact(record,["domain","archiveId","sequence","reportDigest","previousAuditDigest"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<1){
  deny("invalid audit record sequence");
 }
 digest(record.reportDigest);digest(record.previousAuditDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"AUDIT",record.archiveId,record.sequence,
  record.reportDigest,record.previousAuditDigest]),"utf8");
}
function receiptPayload(record,auditorId){
 if(typeof auditorId!=="string"||!ID.test(auditorId))deny("invalid audit receiver ID");
 const bytes=auditPayload(record);
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",auditorId,bytes.toString("base64")]),"utf8");
}
function auditDigest(entry){
 exact(entry,["record","receipts"]);
 const bytes=auditPayload(entry.record);
 if(!Array.isArray(entry.receipts)||entry.receipts.length!==2){
  deny("two forensic audit receipts required");
 }
 const receipts=entry.receipts.map(receipt=>{
  exact(receipt,["auditorId","signature"]);
  if(typeof receipt.auditorId!=="string"||!ID.test(receipt.auditorId)){
   deny("invalid forensic auditor ID");
  }
  sig(receipt.signature);return [receipt.auditorId,receipt.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(receipts[0][0]===receipts[1][0])deny("duplicate forensic auditor receipt");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"AUDIT-HEAD",bytes.toString("base64"),receipts]),"utf8"));
}
function verifyAuditorPins(auditorPins,witnessHistory,initialWitnessPins){
 if(!Array.isArray(auditorPins)||auditorPins.length!==2){
  deny("two independently pinned forensic auditors required");
 }
 const witnessKeys=new Set();
 for(const epoch of witnessHistory.epochs){
  for(const entry of epoch.pins){witnessKeys.add(keyFp(pub(entry.publicKeyPem)));}
 }
 const keys=new Map(),fingerprints=new Set();
 for(const pin of auditorPins){
  exact(pin,["id","publicKeyPem"]);
  if(typeof pin.id!=="string"||!ID.test(pin.id)||keys.has(pin.id)){
   deny("duplicate forensic auditor identity");
  }
  const k=pub(pin.publicKeyPem),fp=keyFp(k);
  if(fingerprints.has(fp)||witnessKeys.has(fp))deny("forensic auditor keys not independent");
  keys.set(pin.id,k);fingerprints.add(fp);
 }
 return keys;
}
/**
 * Reperform the complete read-only v202 forensic recovery check, then verify
 * two independently signed audit receipts per historical audit record.
 * The final audit hash MUST come from an external authenticated channel.
 */
function verifyForensicAuditReceipts(filename,archiveId,handoffs,history,initialWitnessPins,
 externalRosterTip,externalHandoffTip,externalArchiveHead,auditEntries,auditorPins,
 externalAuditTip){
 digest(externalAuditTip);
 // All trust roots are caller-supplied. Never derive them from audit entries.
 const report=verifyRotatedArchiveRecovery(filename,archiveId,handoffs,history,
  initialWitnessPins,externalRosterTip,externalHandoffTip,externalArchiveHead);
 const witnessHistory=verifyWitnessHistory(history,archiveId,initialWitnessPins,
  externalRosterTip);
 const auditors=verifyAuditorPins(auditorPins,witnessHistory,initialWitnessPins);
 const expectedReport=reportDigest(report,archiveId);
 if(!Array.isArray(auditEntries)||auditEntries.length<1||auditEntries.length>10000){
  deny("signed forensic audit receipt history required");
 }
 let prior=auditGenesis(archiveId),count=0;
 for(const entry of auditEntries){
  const bytes=auditPayload(entry.record),next=auditDigest(entry);
  if(entry.record.archiveId!==archiveId||entry.record.sequence!==count+1||
   entry.record.previousAuditDigest!==prior||entry.record.reportDigest!==expectedReport){
   deny("forensic audit replay, changed report or broken predecessor");
  }
  const seen=new Set();
  for(const receipt of entry.receipts){
   if(seen.has(receipt.auditorId)||!auditors.has(receipt.auditorId)){
    deny("untrusted or duplicate forensic auditor receipt");
   }
   seen.add(receipt.auditorId);
   if(!verify(null,receiptPayload(entry.record,receipt.auditorId),
    auditors.get(receipt.auditorId),sig(receipt.signature))){
    deny("forensic auditor receipt signature mismatch");
   }
  }
  prior=next;count++;
 }
 if(prior!==externalAuditTip)deny("external forensic audit receipt tip mismatch");
 return Object.freeze({verdict:"INDEPENDENT_FORENSIC_AUDIT_RECEIPTS_ONLY",
  auditEntriesChecked:count,auditorReceiptsChecked:count*2,
  reportDigest:expectedReport,auditDigest:prior,archiveDigest:report.archiveDigest,
  snapshotsChecked:report.snapshotsChecked});
}
module.exports={DOMAIN,reportDigest,auditGenesis,auditPayload,receiptPayload,auditDigest,
 verifyForensicAuditReceipts};
