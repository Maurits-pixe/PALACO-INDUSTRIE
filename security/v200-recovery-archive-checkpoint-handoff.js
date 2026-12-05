"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v199-durable-recovery-receipt-archive");
const {verifyRecoveryReceipts}=require("./v198-independent-recovery-receipts");

const DOMAIN="PALACO-INDUSTRIE/v200/recovery-receipt-checkpoint-handoff/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovery handoff object");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("recovery handoff accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid recovery checkpoint digest");}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid independent witness key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid independent witness key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 witness public key required");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid independent witness signature");
 const b=Buffer.from(value,"base64");
 if(b.length!==64||b.toString("base64")!==value)deny("noncanonical independent witness signature");
 return b;
}
function witnesses(pins){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned archive witnesses required");
 const result=new Map(),keys=new Set();
 for(const p of pins){
  exact(p,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!ID.test(p.id)||result.has(p.id))deny("duplicate archive witness identity");
  const parsed=key(p.publicKeyPem),fp=hash(parsed.export({type:"spki",format:"der"}));
  if(keys.has(fp))deny("reused independent witness key");
  keys.add(fp);result.set(p.id,{key:parsed,fp});
 }
 return result;
}
function checkpointGenesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function checkpointPayload(record){
 exact(record,["domain","archiveId","sequence","archiveDigest","previousCheckpointDigest",
  "recoveryCheckpointTip","recipientHeads"]);
 if(record.domain!==DOMAIN||typeof record.archiveId!=="string"||!ID.test(record.archiveId)||
  !Number.isSafeInteger(record.sequence)||record.sequence<0)deny("invalid checkpoint record identity");
 digest(record.archiveDigest);digest(record.previousCheckpointDigest);
 digest(record.recoveryCheckpointTip);
 if(!Array.isArray(record.recipientHeads)||record.recipientHeads.length!==2){
  deny("exactly two recipient heads required");
 }
 const seen=new Set(),tips=[];
 for(const head of record.recipientHeads){
  exact(head,["id","tip"]);
  if(typeof head.id!=="string"||!ID.test(head.id)||seen.has(head.id)){
   deny("invalid or duplicate recipient ID");
  }
  seen.add(head.id);digest(head.tip);tips.push([head.id,head.tip]);
 }
 tips.sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(record.recipientHeads[0].id!==tips[0][0]||record.recipientHeads[1].id!==tips[1][0]){
  deny("noncanonical recipient order");
 }
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",record.archiveId,record.sequence,
  record.archiveDigest,record.previousCheckpointDigest,record.recoveryCheckpointTip,tips]),"utf8");
}
function checkpointDigest(checkpoint){
 exact(checkpoint,["record","signatures"]);
 const body=checkpointPayload(checkpoint.record);
 if(!Array.isArray(checkpoint.signatures)||checkpoint.signatures.length!==2){
  deny("two independent checkpoint signatures required");
 }
 const signatures=checkpoint.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid checkpoint signer ID");
  sig(s.signature);
  return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(signatures[0][0]===signatures[1][0])deny("duplicate checkpoint signer");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"SIGNED",body.toString("base64"),signatures]),"utf8"));
}
function verifyCheckpointChain(checkpoints,archiveId,pins,externalTip){
 digest(externalTip);
 const trust=witnesses(pins);
 if(!Array.isArray(checkpoints)||!checkpoints.length||checkpoints.length>10000){
  deny("checkpoint evidence history required");
 }
 let previous=checkpointGenesis(archiveId),lastSequence=-1;
 for(const cp of checkpoints){
  const body=checkpointPayload(cp.record),cpHash=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence<=lastSequence||
   cp.record.previousCheckpointDigest!==previous){
   deny("signed recovery handoff checkpoint rollback or fork");
  }
  const seen=new Set();
  for(const s of cp.signatures){
   if(seen.has(s.witnessId)||!trust.has(s.witnessId))deny("untrusted checkpoint witness");
   seen.add(s.witnessId);
   if(!verify(null,body,trust.get(s.witnessId).key,sig(s.signature))){
    deny("independent archive checkpoint signature mismatch");
   }
  }
  previous=cpHash;lastSequence=cp.record.sequence;
 }
 if(previous!==externalTip)deny("independently authenticated checkpoint endpoint mismatch");
 return Object.freeze({verdict:"INDEPENDENT_RECOVERY_CHECKPOINT_CHAIN_ONLY",
  checkpointsChecked:checkpoints.length,sequence:lastSequence,tip:previous});
}
function assertExtension(before,after){
 if(before.archiveId!==after.archiveId||
  JSON.stringify(before.initialPins)!==JSON.stringify(after.initialPins)||
  JSON.stringify(before.history)!==JSON.stringify(after.history)||
  before.rosterTip!==after.rosterTip)deny("historical recovery trust rewritten");
 if(after.bundle.publications.length<=before.bundle.publications.length){
  deny("recovery publication history truncated");
 }
 for(let i=0;i<before.bundle.publications.length;i++){
  if(JSON.stringify(before.bundle.publications[i])!==JSON.stringify(after.bundle.publications[i])){
   deny("historical recovery publication changed");
  }
 }
 const oldPins=new Map(before.recipients.map(p=>[p.id,p]));
 if(after.recipients.length!==oldPins.size)deny("recovery recipient roster changed");
 for(const p of after.recipients){
  if(!oldPins.has(p.id)||oldPins.get(p.id).publicKeyPem!==p.publicKeyPem){
   deny("historical recipient key changed");
  }
 }
 const oldLedgers=new Map(before.bundle.recipientLedgers.map(l=>[l.recipientId,l]));
 if(oldLedgers.size!==2||after.bundle.recipientLedgers.length!==2)deny("historical receiver count changed");
 for(const ledger of after.bundle.recipientLedgers){
  const old=oldLedgers.get(ledger.recipientId);
  if(!old||ledger.receipts.length<=old.receipts.length)deny("recipient receipt history truncated");
  for(let i=0;i<old.receipts.length;i++){
   if(JSON.stringify(old.receipts[i])!==JSON.stringify(ledger.receipts[i])){
    deny("historical recipient receipt changed");
   }
  }
 }
}
function dbFile(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute database path required");
 const dir=path.dirname(filename);
 if(fs.realpathSync.native(dir)!==dir)deny("noncanonical database directory");
 const parent=fs.lstatSync(dir),file=fs.lstatSync(filename);
 if(!parent.isDirectory()||parent.isSymbolicLink()||!file.isFile()||file.isSymbolicLink()){
  deny("unsafe archive database file");
 }
 return filename;
}
/**
 * Independently replay archived v198 signatures and every v199 hash entry.
 * Exact signed v200 checkpoints bind v199 archive history, v197 terminal
 * checkpoint tip, AND both separately signed v198 recipient receipt heads.
 * Never use archive database heads as independent trust anchors.
 */
function verifyArchiveHandoff(filename,archiveId,checkpoints,pins,externalCheckpointTip,
 externalArchiveHead){
 const signed=verifyCheckpointChain(checkpoints,archiveId,pins,externalCheckpointTip);
 digest(externalArchiveHead);
 const db=new DatabaseSync(dbFile(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
  db.exec("BEGIN");begun=true;
  const integrity=db.prepare("PRAGMA integrity_check").all();
  if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
   deny("SQLite archive integrity check failed");
  }
  const heads=db.prepare("SELECT * FROM v199_head").all();
  if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId){
   deny("persisted archive identity changed");
  }
  const rows=db.prepare("SELECT * FROM v199_snapshots ORDER BY sequence ASC").all();
  if(rows.length!==heads[0].sequence)deny("incomplete persisted archive snapshot history");
  const states=new Map([[0,Object.freeze({digest:genesis(archiveId),recoveryCheckpointTip:null,
   recipientHeads:[]})]]);
  let previousDigest=genesis(archiveId),last=null;
  for(let i=0;i<rows.length;i++){
   const row=rows[i];
   if(row.sequence!==i+1||row.previous_digest!==previousDigest||
    typeof row.evidence_json!=="string"||
    hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
    row.digest!==entryDigest(row.sequence,previousDigest,row.evidence_digest,row.publications_count)){
    deny("persisted recovery archive hash chain corrupted");
   }
   let data;
   try{data=JSON.parse(row.evidence_json);}catch{deny("unreadable recovery evidence");}
   if(JSON.stringify(data)!==row.evidence_json||data.archiveId!==archiveId){
    deny("noncanonical or identity-substituted recovery evidence");
   }
   const result=verifyRecoveryReceipts(data.bundle,data.history,data.archiveId,
    data.initialPins,data.rosterTip,data.checkpointTip,data.recipients);
   if(result.publicationsChecked!==row.publications_count)deny("stored publication count mismatch");
   if(last)assertExtension(last,data);
   last=data;previousDigest=row.digest;
   states.set(row.sequence,Object.freeze({digest:row.digest,
    recoveryCheckpointTip:data.checkpointTip,recipientHeads:result.recipientHeads}));
  }
  if(previousDigest!==heads[0].digest||previousDigest!==externalArchiveHead){
   deny("externally authenticated archive head mismatch");
  }
  for(const cp of checkpoints){
   const state=states.get(cp.record.sequence);
   if(!state||cp.record.archiveDigest!==state.digest){
    deny("signed archive handoff checkpoint mismatches persistent history");
   }
   // The v199 genesis has no v197/v198 receipt proof yet, so the first
   // signed handoff must be after the first real snapshot.
   if(cp.record.sequence===0)deny("genesis cannot claim unissued signed receiver receipts");
   if(cp.record.recoveryCheckpointTip!==state.recoveryCheckpointTip||
    JSON.stringify(cp.record.recipientHeads)!==JSON.stringify(state.recipientHeads)){
    deny("signed archive checkpoint recipient heads differ from verified receipts");
   }
  }
  const final=checkpoints[checkpoints.length-1].record;
  if(final.sequence!==rows.length||final.archiveDigest!==previousDigest){
   deny("missing signed terminal archive checkpoint");
  }
  db.exec("COMMIT");begun=false;
  return Object.freeze({verdict:"EXTERNAL_DUAL_RECIPIENT_HANDOFF_ONLY",
   checkpointsChecked:signed.checkpointsChecked,snapshotsChecked:rows.length,
   finalArchiveDigest:previousDigest,checkpointDigest:signed.tip,
   finalRecipientHeads:Object.freeze(states.get(rows.length).recipientHeads)});
 }finally{
  if(begun){try{db.exec("ROLLBACK");}catch{}}
  db.close();
 }
}
module.exports={DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest,
 verifyCheckpointChain,verifyArchiveHandoff};
