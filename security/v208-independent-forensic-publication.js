"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyRotatedForensicArchive}=require("./v207-rotated-forensic-archive-reconciliation");
const {verifyWitnessHistory}=require("./v206-historical-forensic-checkpoint-witness");

const DOMAIN="PALACO-INDUSTRIE/v208/independent-forensic-attestation-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid authenticated publication digest");}
function sha(data){return createHash("sha256").update(data).digest("hex");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid publication attestation shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("publication accessor forbidden");
 }
}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid publisher key");
 let parsed;try{parsed=createPublicKey(pem);}catch{deny("invalid publisher key");}
 if(parsed.type!=="public"||parsed.asymmetricKeyType!=="ed25519"||
  parsed.export({format:"pem",type:"spki"}).toString()!==pem){
  deny("canonical Ed25519 publisher key required");
 }
 return parsed;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value)){
  deny("invalid publication signature");
 }
 const bytes=Buffer.from(value,"base64");
 if(bytes.length!==64||bytes.toString("base64")!==value)deny("noncanonical publication signature");
 return bytes;
}
function fingerprint(parsed){return sha(parsed.export({format:"der",type:"spki"}));}
function independentPublishers(pins,witnessHistory){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned publication witnesses required");
 const retiredAndCurrent=new Set();
 for(const epoch of witnessHistory.epochs){
  for(const p of epoch.pins){retiredAndCurrent.add(fingerprint(key(p.publicKeyPem)));}
 }
 const keys=new Map(),fingerprints=new Set();
 for(const pin of pins){
  exact(pin,["id","publicKeyPem"]);
  if(typeof pin.id!=="string"||!ID.test(pin.id)||keys.has(pin.id)){
   deny("invalid or duplicate independent publication identity");
  }
  const parsed=key(pin.publicKeyPem),fp=fingerprint(parsed);
  if(fingerprints.has(fp)||retiredAndCurrent.has(fp)){
   deny("publication witness keys must be distinct from historical checkpoint witnesses");
  }
  fingerprints.add(fp);keys.set(pin.id,parsed);
 }
 return keys;
}
function reportDigest(report,archiveId){
 exact(report,["verdict","snapshotsChecked","checkpointsChecked",
  "finalAuditEntriesChecked","finalReportDigest","archiveDigest",
  "checkpointDigest","rosterDigest"]);
 if(report.verdict!=="ROTATED_FORENSIC_ARCHIVE_MATCH_ONLY"||
  typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(report.snapshotsChecked)||report.snapshotsChecked<1||
  !Number.isSafeInteger(report.checkpointsChecked)||report.checkpointsChecked<1||
  !Number.isSafeInteger(report.finalAuditEntriesChecked)||report.finalAuditEntriesChecked<1){
  deny("invalid rotated-forensic report identity");
 }
 digest(report.finalReportDigest);digest(report.archiveDigest);
 digest(report.checkpointDigest);digest(report.rosterDigest);
 return sha(Buffer.from(JSON.stringify([DOMAIN,"REPORT",archiveId,
  report.snapshotsChecked,report.checkpointsChecked,report.finalAuditEntriesChecked,
  report.finalReportDigest,report.archiveDigest,report.checkpointDigest,report.rosterDigest]),"utf8"));
}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function publicationPayload(record){
 exact(record,["domain","archiveId","sequence","reportDigest","archiveDigest",
  "checkpointDigest","rosterDigest","auditEntriesChecked","previousPublicationDigest"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<1||
  !Number.isSafeInteger(record.auditEntriesChecked)||record.auditEntriesChecked<1){
  deny("invalid historical publication identity or sequence");
 }
 for(const field of ["reportDigest","archiveDigest","checkpointDigest","rosterDigest",
  "previousPublicationDigest"])digest(record[field]);
 return Buffer.from(JSON.stringify([DOMAIN,"PUBLISH",record.archiveId,record.sequence,
  record.reportDigest,record.archiveDigest,record.checkpointDigest,
  record.rosterDigest,record.auditEntriesChecked,record.previousPublicationDigest]),"utf8");
}
function signerPayload(record,publisherId){
 if(typeof publisherId!=="string"||!ID.test(publisherId))deny("invalid publisher identity");
 return Buffer.from(JSON.stringify([DOMAIN,"ACK",publisherId,
  publicationPayload(record).toString("base64")]),"utf8");
}
function publicationDigest(entry){
 exact(entry,["record","signatures"]);
 const body=publicationPayload(entry.record);
 if(!Array.isArray(entry.signatures)||entry.signatures.length!==2){
  deny("two independently signed publication receipts required");
 }
 const signatures=entry.signatures.map(s=>{
  exact(s,["publisherId","signature"]);
  if(typeof s.publisherId!=="string"||!ID.test(s.publisherId))deny("invalid publisher signer ID");
  sig(s.signature);
  return [s.publisherId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(signatures[0][0]===signatures[1][0])deny("duplicate publication signer");
 return sha(Buffer.from(JSON.stringify([DOMAIN,"PUBLISHED-HEAD",
  body.toString("base64"),signatures]),"utf8"));
}
function verifyForensicPublications(filename,archiveId,recoveryFile,handoffs,history,
 initialWitnessPins,externalRosterTip,externalHandoffTip,externalArchiveHead,
 publications,publisherPins,externalPublicationTip){
 digest(externalPublicationTip);
 const report=verifyRotatedForensicArchive(filename,archiveId,recoveryFile,handoffs,
  history,initialWitnessPins,externalRosterTip,externalHandoffTip,externalArchiveHead);
 const witnessHistory=verifyWitnessHistory(history,archiveId,initialWitnessPins,externalRosterTip);
 const publishers=independentPublishers(publisherPins,witnessHistory);
 const expected=reportDigest(report,archiveId);
 if(!Array.isArray(publications)||!publications.length||publications.length>10000){
  deny("signed forensic publication history required");
 }
 let prior=genesis(archiveId),count=0;
 for(const entry of publications){
  const signed=publicationDigest(entry);
  if(entry.record.archiveId!==archiveId||entry.record.sequence!==count+1||
   entry.record.previousPublicationDigest!==prior||
   entry.record.reportDigest!==expected||
   entry.record.archiveDigest!==report.archiveDigest||
   entry.record.checkpointDigest!==report.checkpointDigest||
   entry.record.rosterDigest!==report.rosterDigest||
   entry.record.auditEntriesChecked!==report.finalAuditEntriesChecked){
   deny("forensic publication replay, mismatch or broken predecessor");
  }
  const seen=new Set();
  for(const item of entry.signatures){
   if(seen.has(item.publisherId)||!publishers.has(item.publisherId)){
    deny("untrusted or duplicate publication witness");
   }
   seen.add(item.publisherId);
   if(!verify(null,signerPayload(entry.record,item.publisherId),
    publishers.get(item.publisherId),sig(item.signature))){
    deny("independent publication receipt signature mismatch");
   }
  }
  prior=signed;count++;
 }
 if(prior!==externalPublicationTip)deny("external publication terminal anchor mismatch");
 return Object.freeze({verdict:"INDEPENDENT_FORENSIC_PUBLICATION_EVIDENCE_ONLY",
  publicationsChecked:count,signaturesChecked:2*count,
  reportDigest:expected,archiveDigest:report.archiveDigest,
  checkpointDigest:report.checkpointDigest,rosterDigest:report.rosterDigest,
  publicationDigest:prior});
}
function detectForensicPublicationSplitView(left,right){
 // Verify BOTH views using their own independently authenticated roots.
 const fields=["filename","archiveId","recoveryFile","handoffs","history",
  "initialWitnessPins","externalRosterTip","externalHandoffTip",
  "externalArchiveHead","publications","publisherPins","externalPublicationTip"];
 function independentlyVerify(ctx){
  exact(ctx,fields);
  return verifyForensicPublications(ctx.filename,ctx.archiveId,ctx.recoveryFile,
   ctx.handoffs,ctx.history,ctx.initialWitnessPins,ctx.externalRosterTip,
   ctx.externalHandoffTip,ctx.externalArchiveHead,ctx.publications,
   ctx.publisherPins,ctx.externalPublicationTip);
 }
 const a=independentlyVerify(left),b=independentlyVerify(right);
 if(left.archiveId!==right.archiveId)deny("archive identity mismatch between publication views");
 const divergent=a.reportDigest!==b.reportDigest||
  a.archiveDigest!==b.archiveDigest||a.checkpointDigest!==b.checkpointDigest||
  a.rosterDigest!==b.rosterDigest;
 return Object.freeze({verdict:divergent?
  "FORENSIC_PUBLICATION_SPLIT_VIEW_DETECTED":"NO_FORENSIC_PUBLICATION_CONFLICT_ONLY",
  leftTip:a.publicationDigest,rightTip:b.publicationDigest});
}
module.exports={DOMAIN,genesis,reportDigest,publicationPayload,signerPayload,
 publicationDigest,verifyForensicPublications,detectForensicPublicationSplitView};
