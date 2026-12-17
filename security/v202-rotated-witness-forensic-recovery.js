"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v199-durable-recovery-receipt-archive");
const {verifyRecoveryReceipts}=require("./v198-independent-recovery-receipts");
const {verifyHistoricalHandoffs}=require("./v201-historical-archive-witness-handoffs");

const DOMAIN="PALACO-INDUSTRIE/v202/rotated-witness-forensic-reconciliation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function hash(value){return createHash("sha256").update(value).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid external forensic anchor");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovered evidence fields");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("recovered evidence accessor forbidden");
 }
}
function dbFile(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute database path required");
 const dir=path.dirname(filename);
 if(fs.realpathSync.native(dir)!==dir)deny("noncanonical archive directory");
 const parent=fs.lstatSync(dir),file=fs.lstatSync(filename);
 if(!parent.isDirectory()||parent.isSymbolicLink()||!file.isFile()||file.isSymbolicLink()){
  deny("unsafe recovered archive database file");
 }
 return filename;
}
function canonicalize(input){
 exact(input,["archiveId","bundle","checkpointTip","history","initialPins","recipients","rosterTip"]);
 let serialized;
 try{serialized=JSON.stringify(input);}catch{deny("unserializable recovered evidence");}
 if(typeof serialized!=="string"||Buffer.byteLength(serialized,"utf8")>4000000){
  deny("oversized recovered evidence");
 }
 let parsed;try{parsed=JSON.parse(serialized);}catch{deny("unreadable recovered evidence");}
 exact(parsed,["archiveId","bundle","checkpointTip","history","initialPins","recipients","rosterTip"]);
 return {serialized,parsed};
}
function verifyExtension(previous,current){
 if(previous.archiveId!==current.archiveId||
  JSON.stringify(previous.initialPins)!==JSON.stringify(current.initialPins)||
  JSON.stringify(previous.history)!==JSON.stringify(current.history)||
  previous.rosterTip!==current.rosterTip){
  deny("historical recovery root or witness roster rewritten");
 }
 const oldPub=previous.bundle.publications,newPub=current.bundle.publications;
 if(!Array.isArray(oldPub)||!Array.isArray(newPub)||newPub.length<=oldPub.length){
  deny("historical recovery publication sequence not extended");
 }
 for(let i=0;i<oldPub.length;i++){
  if(JSON.stringify(oldPub[i])!==JSON.stringify(newPub[i])){
   deny("historical signed recovery publication rewritten");
  }
 }
 if(!Array.isArray(previous.recipients)||!Array.isArray(current.recipients)||
  current.recipients.length!==previous.recipients.length){
  deny("recipient roster changed");
 }
 const oldPins=new Map(previous.recipients.map(pin=>[pin.id,pin.publicKeyPem]));
 if(oldPins.size!==2||current.recipients.some(pin=>oldPins.get(pin.id)!==pin.publicKeyPem)){
  deny("historical recipient key substituted");
 }
 const oldLedgers=new Map(previous.bundle.recipientLedgers.map(l=>[l.recipientId,l]));
 const nextLedgers=current.bundle.recipientLedgers;
 if(oldLedgers.size!==2||nextLedgers.length!==2)deny("recipient ledger cardinality changed");
 const seen=new Set();
 for(const ledger of nextLedgers){
  if(seen.has(ledger.recipientId))deny("duplicate historical recipient ledger");
  seen.add(ledger.recipientId);
  const old=oldLedgers.get(ledger.recipientId);
  if(!old||ledger.receipts.length<=old.receipts.length){
   deny("historical recipient receipt sequence not extended");
  }
  for(let i=0;i<old.receipts.length;i++){
   if(JSON.stringify(old.receipts[i])!==JSON.stringify(ledger.receipts[i])){
    deny("historical signed recipient receipt rewritten");
   }
  }
 }
}
/**
 * Independently verifies every v199 snapshot, full v197/v198 signatures, strict
 * historical receipt extension, and v201 rotated-witness attestations for exact
 * archived versions. This never repairs or writes a database.
 */
function verifyRotatedArchiveRecovery(filename,archiveId,handoffs,history,initialPins,
 externalRosterTip,externalHandoffTip,externalArchiveHead){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid recovered archive identity");
 const signed=verifyHistoricalHandoffs(handoffs,history,archiveId,initialPins,
  externalRosterTip,externalHandoffTip);
 checkDigest(externalArchiveHead);
 const db=new DatabaseSync(dbFile(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
  db.exec("BEGIN");begun=true;
  const integrity=db.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
   deny("SQLite recovered archive integrity check failed");
  }
  const heads=db.prepare("SELECT * FROM v199_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||
   !Number.isSafeInteger(heads[0].sequence)||heads[0].sequence<0){
   deny("recovered archive identity or head cardinality mismatch");
  }
  const rows=db.prepare("SELECT * FROM v199_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence)deny("incomplete recovered snapshot history");
  const snapshots=new Map();
  let prior=genesis(archiveId),previous=null,receiptCount=0;
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==prior||
    typeof row.evidence_json!=="string"||
    hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
    entryDigest(row.sequence,prior,row.evidence_digest,row.publications_count)!==row.digest){
    deny("recovered archive hash chain corrupted");
   }
   let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable recovered snapshot JSON");}
   const canonical=canonicalize(raw);
   if(canonical.serialized!==row.evidence_json||canonical.parsed.archiveId!==archiveId){
    deny("noncanonical or identity-substituted recovery snapshot");
   }
   const data=canonical.parsed;
   const result=verifyRecoveryReceipts(data.bundle,data.history,data.archiveId,
    data.initialPins,data.rosterTip,data.checkpointTip,data.recipients);
   if(result.publicationsChecked!==row.publications_count){
    deny("persisted recovery publication count differs from proof");
   }
   if(previous)verifyExtension(previous,data);
   previous=data;prior=row.digest;receiptCount=result.receiptsChecked;
   snapshots.set(row.sequence,{archiveDigest:row.digest,
    recoveryCheckpointTip:data.checkpointTip,recipientHeads:result.recipientHeads});
  }
  if(prior!==heads[0].digest||prior!==externalArchiveHead){
   deny("externally authenticated recovered archive head mismatch");
  }
  for(const record of signed.records){
   if(record.sequence<1)deny("genesis cannot carry recovery receipt evidence");
   const saved=snapshots.get(record.sequence);
   if(!saved||record.archiveDigest!==saved.archiveDigest){
    deny("rotated witness checkpoint mismatches recovered archive");
   }
   if(record.recoveryCheckpointTip!==saved.recoveryCheckpointTip||
    JSON.stringify(record.recipientHeads)!==JSON.stringify(saved.recipientHeads)){
    deny("rotated witness handoff disagrees with recipient evidence");
   }
  }
  const terminal=signed.records[signed.records.length-1];
  if(terminal.sequence!==rows.length||terminal.archiveDigest!==prior){
   deny("missing signed rotated-witness terminal checkpoint");
  }
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"ROTATED_WITNESS_FORENSIC_MATCH_ONLY",
   snapshotsChecked:rows.length,handoffsChecked:signed.handoffsChecked,
   receiptsChecked:receiptCount,archiveDigest:prior,
   rosterDigest:signed.rosterDigest,checkpointDigest:signed.checkpointDigest,
   finalRecipientHeads:Object.freeze(snapshots.get(rows.length).recipientHeads)});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
module.exports={DOMAIN,verifyRotatedArchiveRecovery};
