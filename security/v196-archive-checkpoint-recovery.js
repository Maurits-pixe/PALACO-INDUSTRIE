"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v195-durable-transparency-archive");
const {verifyTransparencyHandoff}=require("./v194-independent-transparency-receipts");

const DOMAIN="PALACO-INDUSTRIE/v196/archive-checkpoint-recovery/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovery evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("recovery evidence accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid external recovery digest");}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid recovery witness key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid recovery witness key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
    k.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 recovery witness key required");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid recovery signature");
 const b=Buffer.from(value,"base64");
 if(b.length!==64||b.toString("base64")!==value)deny("noncanonical recovery signature");
 return b;
}
function witnesses(pins){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned archive witnesses required");
 const seen=new Set(),keys=new Map();
 for(const pin of pins){
  exact(pin,["id","publicKeyPem"]);
  if(typeof pin.id!=="string"||!ID.test(pin.id)||keys.has(pin.id))deny("duplicate archive witness identity");
  const k=key(pin.publicKeyPem),fp=hash(k.export({type:"spki",format:"der"}));
  if(seen.has(fp))deny("nonindependent archive witness keys");
  seen.add(fp);keys.set(pin.id,k);
 }
 return keys;
}
function checkpointGenesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function checkpointPayload(record){
 exact(record,["domain","archiveId","sequence","archiveDigest","previousCheckpointDigest"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<0)deny("invalid archive checkpoint sequence");
 checkDigest(record.archiveDigest);checkDigest(record.previousCheckpointDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",record.archiveId,record.sequence,
  record.archiveDigest,record.previousCheckpointDigest]),"utf8");
}
function checkpointDigest(checkpoint){
 exact(checkpoint,["record","signatures"]);
 const body=checkpointPayload(checkpoint.record);
 if(!Array.isArray(checkpoint.signatures)||checkpoint.signatures.length!==2){
  deny("two archive checkpoint signatures required");
 }
 const signatures=checkpoint.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid archive witness identity");
  sig(s.signature);
  return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(signatures[0][0]===signatures[1][0])deny("duplicate archive checkpoint witness");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"SIGNED",body.toString("base64"),signatures]),"utf8"));
}
function verifyCheckpointSuccession(checkpoints,archiveId,pins,externalTip){
 checkDigest(externalTip);
 const pinned=witnesses(pins);
 if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>10000){
  deny("signed archive checkpoints required");
 }
 let prior=checkpointGenesis(archiveId),last=-1;
 for(const cp of checkpoints){
  const body=checkpointPayload(cp.record),cpHash=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence<=last||
    cp.record.previousCheckpointDigest!==prior)deny("archive checkpoint replay or fork");
  const seen=new Set();
  for(const s of cp.signatures){
   if(!pinned.has(s.witnessId)||seen.has(s.witnessId))deny("untrusted or duplicate archive witness");
   seen.add(s.witnessId);
   if(!verify(null,body,pinned.get(s.witnessId),sig(s.signature))){
    deny("archive witness signature mismatch");
   }
  }
  prior=cpHash;last=cp.record.sequence;
 }
 if(prior!==externalTip)deny("external archive checkpoint tip mismatch");
 return Object.freeze({verdict:"SIGNED_ARCHIVE_CHECKPOINTS_ONLY",
  checkpointsChecked:checkpoints.length,sequence:last,tip:prior,
  archiveDigest:checkpoints[checkpoints.length-1].record.archiveDigest});
}
function filePath(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute archive path required");
 const dir=path.dirname(filename);
 if(fs.realpathSync.native(dir)!==dir)deny("noncanonical archive directory");
 const parent=fs.lstatSync(dir),file=fs.lstatSync(filename);
 if(!parent.isDirectory()||parent.isSymbolicLink()||!file.isFile()||file.isSymbolicLink()){
  deny("unsafe archive database file");
 }
 return filename;
}
function assertExtension(before,after){
 if(before.registryId!==after.registryId||
  JSON.stringify(before.initialPins)!==JSON.stringify(after.initialPins)||
  JSON.stringify(before.history)!==JSON.stringify(after.history)||
  before.rosterTip!==after.rosterTip)deny("historical archive trust state rewritten");
 const a=before.bundle,b=after.bundle;
 if(b.publications.length<=a.publications.length)deny("historical archive not extended");
 for(let i=0;i<a.publications.length;i++){
  if(JSON.stringify(a.publications[i])!==JSON.stringify(b.publications[i])){
   deny("historical checkpoint publication rewritten");
  }
 }
 for(const old of a.receiverLedgers){
  const current=b.receiverLedgers.find(x=>x.receiverId===old.receiverId);
  if(!current||current.receipts.length<=old.receipts.length)deny("receiver history missing or regressed");
  for(let i=0;i<old.receipts.length;i++){
   if(JSON.stringify(old.receipts[i])!==JSON.stringify(current.receipts[i])){
    deny("historical receiver receipt rewritten");
   }
  }
 }
 const oldKeys=new Map(before.receivers.map(x=>[x.id,x.publicKeyPem]));
 if(after.receivers.length!==oldKeys.size||after.receivers.some(x=>oldKeys.get(x.id)!==x.publicKeyPem)){
  deny("historical receiver keys changed");
 }
}
/**
 * Read-only independent recovery verifier. Replays ALL v195 snapshots,
 * v194 signatures, receiver chains and the v195 SHA256 chain before comparing
 * every signed v196 checkpoint to its exact historical archive state.
 */
function verifyRecoveredArchive(filename,archiveId,checkpoints,pins,externalCheckpointTip,
 externalArchiveHead){
 const signed=verifyCheckpointSuccession(checkpoints,archiveId,pins,externalCheckpointTip);
 checkDigest(externalArchiveHead);
 const db=new DatabaseSync(filePath(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
  db.exec("BEGIN");begun=true;
  const integrity=db.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite integrity check failed");
  const heads=db.prepare("SELECT * FROM v195_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId){
   deny("recovered archive identity mismatch");
  }
  const rows=db.prepare("SELECT * FROM v195_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence)deny("incomplete recovered archive history");
  const bySeq=new Map([[0,genesis(archiveId)]]);
  let prev=genesis(archiveId),last=null,receiptCount=0;
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==prev||
     typeof row.archive_json!=="string"||
     hash(Buffer.from(row.archive_json,"utf8"))!==row.archive_hash||
     entryDigest(row.sequence,prev,row.archive_hash,row.publication_count)!==row.digest){
    deny("recovered archive lineage corrupt");
   }
   let data;
   try{data=JSON.parse(row.archive_json);}catch{deny("unreadable recovered evidence");}
   if(JSON.stringify(data)!==row.archive_json)deny("noncanonical recovered archive encoding");
   const checked=verifyTransparencyHandoff(data.bundle,data.history,data.registryId,
    data.initialPins,data.rosterTip,data.checkpointTip,data.receivers);
   if(checked.publicationsChecked!==row.publication_count){
    deny("recovered publication count mismatch");
   }
   if(last)assertExtension(last,data);
   last=data;receiptCount=checked.receiptsChecked;
   prev=row.digest;bySeq.set(row.sequence,row.digest);
  }
  if(heads[0].digest!==prev||externalArchiveHead!==prev){
   deny("externally anchored recovered archive head mismatch");
  }
  for(const cp of checkpoints){
   if(bySeq.get(cp.record.sequence)!==cp.record.archiveDigest){
    deny("signed recovery checkpoint conflicts with archive history");
   }
  }
  const final=checkpoints[checkpoints.length-1].record;
  if(final.sequence!==rows.length||final.archiveDigest!==prev){
   deny("uncheckpointed recovered archive head");
  }
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"EXTERNAL_RECOVERY_ARCHIVE_MATCH_ONLY",
   checkpointsChecked:signed.checkpointsChecked,snapshotsChecked:rows.length,
   receiptsChecked:receiptCount,archiveDigest:prev,checkpointDigest:signed.tip});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
function detectRecoverySplitView(left,right,archiveId,pins,leftTip,rightTip){
 const a=verifyCheckpointSuccession(left,archiveId,pins,leftTip);
 const b=verifyCheckpointSuccession(right,archiveId,pins,rightTip);
 const leftBySequence=new Map(left.map(cp=>[cp.record.sequence,cp.record.archiveDigest]));
 let divergence=null;
 for(const cp of right){
  if(leftBySequence.has(cp.record.sequence)&&
    leftBySequence.get(cp.record.sequence)!==cp.record.archiveDigest){
   divergence=cp.record.sequence;break;
  }
 }
 return Object.freeze({verdict:divergence===null?
  "NO_RECOVERY_SPLIT_VIEW_ONLY":"RECOVERY_SPLIT_VIEW_DETECTED",
  divergentSequence:divergence,leftTip:a.tip,rightTip:b.tip});
}
module.exports={DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest,
 verifyCheckpointSuccession,verifyRecoveredArchive,detectRecoverySplitView};
