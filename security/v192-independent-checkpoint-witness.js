"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v191-durable-incident-registry");

const DOMAIN="PALACO-INDUSTRIE/v192/incident-checkpoint-witness/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,fields){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid checkpoint schema");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("checkpoint accessor forbidden");
  }
}
function hash(bytes){return createHash("sha256").update(bytes).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid checkpoint digest");}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid witness public key");
  let k;try{k=createPublicKey(pem);}catch{deny("invalid witness public key");}
  if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
    k.export({format:"pem",type:"spki"}).toString()!==pem)deny("canonical Ed25519 witness public key required");
  return k;
}
function sig(value){
  if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid witness signature");
  const b=Buffer.from(value,"base64");
  if(b.length!==64||b.toString("base64")!==value)deny("noncanonical witness signature");
  return b;
}
function payload(record){
  exact(record,["domain","registryId","sequence","registryDigest","previousCheckpointDigest"]);
  if(record.domain!==DOMAIN||typeof record.registryId!=="string"||!ID.test(record.registryId)||
    !Number.isSafeInteger(record.sequence)||record.sequence<0)deny("invalid checkpoint identity or sequence");
  checkDigest(record.registryDigest);checkDigest(record.previousCheckpointDigest);
  return Buffer.from(JSON.stringify([DOMAIN,record.registryId,record.sequence,
    record.registryDigest,record.previousCheckpointDigest]),"utf8");
}
function checkpointHash(checkpoint){
  exact(checkpoint,["record","signatures"]);
  const bytes=payload(checkpoint.record);
  if(!Array.isArray(checkpoint.signatures)||checkpoint.signatures.length!==2)deny("two witness signatures required");
  const sorted=checkpoint.signatures.map(s=>{
    exact(s,["witnessId","signature"]);
    if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid witness identity");
    sig(s.signature);
    return [s.witnessId,s.signature];
  }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
  if(sorted[0][0]===sorted[1][0])deny("duplicate witness identity");
  return hash(Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",bytes.toString("base64"),sorted]),"utf8"));
}
function rootCheckpointDigest(registryId){
  return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",registryId]),"utf8"));
}
function witnessRoster(pins){
  if(!Array.isArray(pins)||pins.length!==2)deny("two independent pinned witnesses required");
  const result=new Map(),der=new Set();
  for(const p of pins){
    exact(p,["id","publicKeyPem"]);
    if(typeof p.id!=="string"||!ID.test(p.id)||result.has(p.id))deny("duplicate or invalid witness ID");
    const k=key(p.publicKeyPem);
    const fp=hash(k.export({type:"spki",format:"der"}));
    if(der.has(fp))deny("nonindependent witness keys");
    der.add(fp);result.set(p.id,k);
  }
  return result;
}
function verifyCheckpointChain(checkpoints,registryId,pins,externallyTrustedTip){
  if(typeof registryId!=="string"||!ID.test(registryId))deny("invalid registry identity");
  checkDigest(externallyTrustedTip);
  const roster=witnessRoster(pins);
  if(!Array.isArray(checkpoints)||checkpoints.length<1||checkpoints.length>10000){
    deny("checkpoint history required");
  }
  let previous=rootCheckpointDigest(registryId),lastSequence=-1;
  for(const cp of checkpoints){
    const digest=checkpointHash(cp),record=cp.record,bytes=payload(record);
    if(record.registryId!==registryId||record.sequence<=lastSequence||
      record.previousCheckpointDigest!==previous)deny("checkpoint rollback, fork or identity substitution");
    const seen=new Set();
    for(const s of cp.signatures){
      if(!roster.has(s.witnessId)||seen.has(s.witnessId))deny("untrusted or duplicate witness");
      seen.add(s.witnessId);
      if(!verify(null,bytes,roster.get(s.witnessId),sig(s.signature))){
        deny("independent witness signature mismatch");
      }
    }
    previous=digest;lastSequence=record.sequence;
  }
  if(previous!==externallyTrustedTip)deny("checkpoint terminal trust anchor mismatch");
  return Object.freeze({verdict:"INDEPENDENT_CHECKPOINT_CHAIN_ONLY",
    checkpointsChecked:checkpoints.length,sequence:lastSequence,
    registryDigest:checkpoints[checkpoints.length-1].record.registryDigest,
    checkpointDigest:previous});
}
function dbFile(filename){
  if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute database path required");
  const dir=path.dirname(filename);
  if(fs.realpathSync.native(dir)!==dir)deny("noncanonical database directory");
  const st=fs.lstatSync(dir),file=fs.lstatSync(filename);
  if(!st.isDirectory()||st.isSymbolicLink()||!file.isFile()||file.isSymbolicLink()){
    deny("unsafe checkpoint database path");
  }
  return filename;
}
function verifyCheckpointAgainstRegistry(filename,registryId,checkpoints,pins,externallyTrustedTip){
  const chain=verifyCheckpointChain(checkpoints,registryId,pins,externallyTrustedTip);
  const db=new DatabaseSync(dbFile(filename),{readOnly:true,timeout:3000});
  let begun=false;
  try{
    db.exec("BEGIN");begun=true;
    const integrity=db.prepare("PRAGMA integrity_check").all();
    if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite integrity check failed");
    const heads=db.prepare("SELECT * FROM v191_head").all();
    if(heads.length!==1||heads[0].id!==1||heads[0].registry_id!==registryId){
      deny("persisted registry identity mismatch");
    }
    const rows=db.prepare("SELECT * FROM v191_incidents ORDER BY sequence ASC").all();
    if(rows.length!==heads[0].sequence)deny("registry incident history incomplete");
    const bySequence=new Map([[0,genesis(registryId)]]);
    let previous=genesis(registryId);
    for(let i=0;i<rows.length;i++){
      const row=rows[i];
      if(row.sequence!==i+1||row.previous_digest!==previous||
        typeof row.evidence_json!=="string"||
        hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
        row.digest!==entryDigest(row.sequence,previous,row.incident_digest,row.evidence_digest)){
        deny("persisted incident lineage corrupt");
      }
      previous=row.digest;bySequence.set(row.sequence,row.digest);
    }
    if(heads[0].digest!==previous)deny("persisted register head mismatch");
    for(const cp of checkpoints){
      if(bySequence.get(cp.record.sequence)!==cp.record.registryDigest){
        deny("signed checkpoint conflicts with persisted registry history");
      }
    }
    const final=checkpoints[checkpoints.length-1].record;
    if(final.sequence!==heads[0].sequence||final.registryDigest!==heads[0].digest){
      deny("uncheckpointed registry head");
    }
    db.exec("COMMIT");begun=false;
    return Object.freeze({verdict:"CHECKPOINT_REGISTRY_MATCH_ONLY",
      sequence:chain.sequence,checkpointsChecked:chain.checkpointsChecked,
      incidentsChecked:rows.length,checkpointDigest:chain.checkpointDigest});
  }finally{
    if(begun){try{db.exec("ROLLBACK");}catch{}}
    db.close();
  }
}
function detectCheckpointSplitView(left,right,registryId,pins,leftTrustedTip,rightTrustedTip){
  const a=verifyCheckpointChain(left,registryId,pins,leftTrustedTip);
  const b=verifyCheckpointChain(right,registryId,pins,rightTrustedTip);
  const leftBySequence=new Map(left.map(cp=>[cp.record.sequence,cp.record.registryDigest]));
  let splitSequence=null;
  for(const cp of right){
    if(leftBySequence.has(cp.record.sequence)&&
       leftBySequence.get(cp.record.sequence)!==cp.record.registryDigest){
      splitSequence=cp.record.sequence;break;
    }
  }
  return Object.freeze({verdict:splitSequence===null?
    "NO_COMMON_CHECKPOINT_CONFLICT_ONLY":"CHECKPOINT_SPLIT_VIEW_DETECTED",
    splitSequence,leftHead:a.registryDigest,rightHead:b.registryDigest});
}
module.exports={DOMAIN,payload,checkpointHash,rootCheckpointDigest,
  verifyCheckpointChain,verifyCheckpointAgainstRegistry,detectCheckpointSplitView};
