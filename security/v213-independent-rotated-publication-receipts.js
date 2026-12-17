"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyRotatedPublicationArchive}=require("./v212-rotated-publication-archive-reconciliation");
const {verifyWitnessHistory}=require("./v211-historical-publication-checkpoint-witness");

const DOMAIN="PALACO-INDUSTRIE/v213/independent-rotated-publication-receipts/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function sha(input){return createHash("sha256").update(input).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external publication receipt anchor");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid independent receipt evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("receipt accessor forbidden");
 }
}
function publicKey(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid receipt public key");
 let key;try{key=createPublicKey(pem);}catch{deny("invalid receipt public key");}
 if(key.type!=="public"||key.asymmetricKeyType!=="ed25519"||
  key.export({type:"spki",format:"pem"}).toString()!==pem){
  deny("noncanonical Ed25519 receipt key");
 }
 return key;
}
function signature(raw){
 if(typeof raw!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(raw)){
  deny("invalid receipt signature encoding");
 }
 const bytes=Buffer.from(raw,"base64");
 if(bytes.length!==64||bytes.toString("base64")!==raw){
  deny("noncanonical receipt signature");
 }
 return bytes;
}
function keyFingerprint(key){return sha(key.export({type:"spki",format:"der"}));}
function independentRecipients(pins,historicalWitnesses){
 if(!Array.isArray(pins)||pins.length!==2){
  deny("two independently pinned receipt recipients required");
 }
 const forbidden=new Set();
 for(const epoch of historicalWitnesses.epochs){
  for(const pin of epoch.pins)forbidden.add(keyFingerprint(publicKey(pin.publicKeyPem)));
 }
 const result=new Map(),fingerprints=new Set();
 for(const pin of pins){
  exact(pin,["id","publicKeyPem"]);
  if(typeof pin.id!=="string"||!ID.test(pin.id)||result.has(pin.id)){
   deny("invalid or duplicate independent receipt recipient");
  }
  const key=publicKey(pin.publicKeyPem),fp=keyFingerprint(key);
  if(fingerprints.has(fp)||forbidden.has(fp)){
   deny("receipt keys reused from independent checkpoint witnesses");
  }
  fingerprints.add(fp);result.set(pin.id,key);
 }
 return result;
}
function reportDigest(report,archiveId){
 exact(report,["verdict","snapshotsChecked","checkpointsChecked",
  "publicationsChecked","reportDigest","archiveDigest","checkpointDigest","rosterDigest"]);
 if(report.verdict!=="ROTATED_PUBLICATION_ARCHIVE_MATCH_ONLY"||
  typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(report.snapshotsChecked)||report.snapshotsChecked<1||
  !Number.isSafeInteger(report.checkpointsChecked)||report.checkpointsChecked<1||
  !Number.isSafeInteger(report.publicationsChecked)||report.publicationsChecked<1){
  deny("invalid rotated publication audit report");
 }
 digest(report.reportDigest);digest(report.archiveDigest);
 digest(report.checkpointDigest);digest(report.rosterDigest);
 return sha(Buffer.from(JSON.stringify([DOMAIN,"REPORT",archiveId,
  report.snapshotsChecked,report.checkpointsChecked,report.publicationsChecked,
  report.reportDigest,report.archiveDigest,report.checkpointDigest,report.rosterDigest]),"utf8"));
}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function receiptPayload(record,recipientId){
 exact(record,["domain","archiveId","sequence","reportDigest","archiveDigest",
  "checkpointDigest","rosterDigest","publicationsChecked","previousReceiptDigest"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<1||
  !Number.isSafeInteger(record.publicationsChecked)||record.publicationsChecked<1||
  typeof recipientId!=="string"||!ID.test(recipientId)){
  deny("invalid independent recovery receipt identity or count");
 }
 for(const field of ["reportDigest","archiveDigest","checkpointDigest","rosterDigest",
  "previousReceiptDigest"])digest(record[field]);
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",recipientId,record.archiveId,
  record.sequence,record.reportDigest,record.archiveDigest,
  record.checkpointDigest,record.rosterDigest,record.publicationsChecked,
  record.previousReceiptDigest]),"utf8");
}
function receiptDigest(entry){
 exact(entry,["record","receipts"]);
 if(!Array.isArray(entry.receipts)||entry.receipts.length!==2){
  deny("two independently signed external receipts required");
 }
 const recipients=entry.receipts.map(receipt=>{
  exact(receipt,["recipientId","signature"]);
  if(typeof receipt.recipientId!=="string"||!ID.test(receipt.recipientId)){
   deny("invalid receipt recipient ID");
  }
  receiptPayload(entry.record,receipt.recipientId);signature(receipt.signature);
  return [receipt.recipientId,receipt.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(recipients[0][0]===recipients[1][0])deny("duplicate external receipt identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"SIGNED-RECEIPT",recipients,
  entry.record.archiveId,entry.record.sequence,entry.record.reportDigest,
  entry.record.archiveDigest,entry.record.checkpointDigest,entry.record.rosterDigest,
  entry.record.publicationsChecked,entry.record.previousReceiptDigest]),"utf8"));
}
function verifyHistoricalExternalReceipts(filename,archiveId,forensicFile,recoveryFile,
 handoffs,history,initialPins,externalRosterTip,externalCheckpointTip,externalArchiveHead,
 receipts,recipientPins,externalReceiptTip){
 digest(externalReceiptTip);
 const report=verifyRotatedPublicationArchive(filename,archiveId,forensicFile,recoveryFile,
  handoffs,history,initialPins,externalRosterTip,externalCheckpointTip,externalArchiveHead);
 const witnessHistory=verifyWitnessHistory(history,archiveId,initialPins,externalRosterTip);
 const recipients=independentRecipients(recipientPins,witnessHistory);
 const expected=reportDigest(report,archiveId);
 if(!Array.isArray(receipts)||!receipts.length||receipts.length>10000){
  deny("signed independent receipt history required");
 }
 let prior=genesis(archiveId),count=0;
 for(const entry of receipts){
  const signed=receiptDigest(entry),record=entry.record;
  if(record.archiveId!==archiveId||record.sequence!==count+1||
   record.previousReceiptDigest!==prior||record.reportDigest!==expected||
   record.archiveDigest!==report.archiveDigest||
   record.checkpointDigest!==report.checkpointDigest||
   record.rosterDigest!==report.rosterDigest||
   record.publicationsChecked!==report.publicationsChecked){
   deny("independent receipt replay, fork or mismatched forensic report");
  }
  const seen=new Set();
  for(const receipt of entry.receipts){
   if(seen.has(receipt.recipientId)||!recipients.has(receipt.recipientId)){
    deny("untrusted or duplicate external receipt recipient");
   }
   seen.add(receipt.recipientId);
   if(!verify(null,receiptPayload(record,receipt.recipientId),
    recipients.get(receipt.recipientId),signature(receipt.signature))){
    deny("independent external receipt signature mismatch");
   }
  }
  prior=signed;count++;
 }
 if(prior!==externalReceiptTip)deny("external historical receipt terminal anchor mismatch");
 return Object.freeze({verdict:"INDEPENDENT_ROTATED_PUBLICATION_RECEIPTS_ONLY",
  receiptsChecked:count,signaturesChecked:2*count,reportDigest:expected,
  archiveDigest:report.archiveDigest,checkpointDigest:report.checkpointDigest,
  rosterDigest:report.rosterDigest,receiptDigest:prior});
}
const VIEW_FIELDS=["filename","archiveId","forensicFile","recoveryFile",
 "handoffs","history","initialPins","externalRosterTip","externalCheckpointTip",
 "externalArchiveHead","receipts","recipientPins","externalReceiptTip"];
function verifyView(view){
 exact(view,VIEW_FIELDS);
 return verifyHistoricalExternalReceipts(view.filename,view.archiveId,view.forensicFile,
  view.recoveryFile,view.handoffs,view.history,view.initialPins,view.externalRosterTip,
  view.externalCheckpointTip,view.externalArchiveHead,view.receipts,
  view.recipientPins,view.externalReceiptTip);
}
function detectExternalReceiptSplitView(left,right){
 // Both views are independently verified, with their own off-host anchors.
 const a=verifyView(left),b=verifyView(right);
 if(left.archiveId!==right.archiveId)deny("external receipt archive identity mismatch");
 const conflict=a.reportDigest!==b.reportDigest||
  a.archiveDigest!==b.archiveDigest||a.checkpointDigest!==b.checkpointDigest||
  a.rosterDigest!==b.rosterDigest;
 return Object.freeze({verdict:conflict?
  "EXTERNAL_RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED":"NO_EXTERNAL_RECEIPT_CONFLICT_ONLY",
  leftTip:a.receiptDigest,rightTip:b.receiptDigest});
}
module.exports={DOMAIN,genesis,reportDigest,receiptPayload,receiptDigest,
 verifyHistoricalExternalReceipts,detectExternalReceiptSplitView};
