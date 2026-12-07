"use strict";
// v215 — independently signed incident checkpoints, provenance replay and pinned rollback checks.
// External signer custody and distribution of externally pinned heads remain out of scope.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {RemoteConflictQuarantine}=require("./v214-status-conflict-quarantine");
const DOMAIN="PALACO-INDUSTRIE/v215/independent-incident-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid SHA-256 digest");return v;}
function count(n){if(!Number.isSafeInteger(n)||n<0)deny("invalid sequence");return n;}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function sha(b){return createHash("sha256").update(b).digest("hex");}
function encoded(v){return Buffer.from(JSON.stringify(v),"utf8");}
function genesis(registerId){return sha(encoded([DOMAIN,"GENESIS",id(registerId)]));}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("invalid checkpoint domain or authorization");
 return encoded([DOMAIN,"CHECKPOINT",id(cp.registerId),count(cp.revision),
  count(cp.incidentSequence),hex(cp.incidentHash),hex(cp.previousCheckpoint),
  "DENY"]);
}
function checkpointHash(cp){return sha(bytes(cp));}
function trustedKeys(trust){
 if(!obj(trust)||!Array.isArray(trust.witnesses)||trust.witnesses.length<2||
   trust.witnesses.length>32)deny("two independently trusted witnesses required");
 const keys=new Map(),fingerprints=new Set();
 for(const w of trust.witnesses){
  if(!obj(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
   deny("invalid checkpoint witness key");
  const name=id(w.id);
  if(keys.has(name))deny("duplicate witness identity");
  let key;
  try{key=createPublicKey(w.publicKeyPem);}catch{deny("malformed checkpoint witness key");}
  if(key.asymmetricKeyType!=="ed25519")deny("checkpoint witness algorithm mismatch");
  const fp=sha(key.export({format:"der",type:"spki"}));
  if(fingerprints.has(fp))deny("checkpoint witnesses reuse signing keys");
  fingerprints.add(fp);keys.set(name,key);
 }
 return keys;
}
function verifyCheckpoint(cp,signatures,trust){
 const message=bytes(cp),keys=trustedKeys(trust),seen=new Set();
 if(!Array.isArray(signatures)||signatures.length<2||
   signatures.length>keys.size)deny("two checkpoint signatures required");
 for(const r of signatures){
  if(!obj(r))deny("malformed checkpoint signature receipt");
  const name=id(r.witnessId);
  if(seen.has(name)||!keys.has(name))deny("duplicate or untrusted checkpoint witness");
  seen.add(name);
  if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))
   deny("invalid checkpoint signature encoding");
  const sig=Buffer.from(r.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==r.signature||
    !verify(null,message,keys.get(name),sig))deny("checkpoint signature mismatch");
 }
 return Object.freeze({verdict:"INDEPENDENT_CHECKPOINT_SIGNATURES_ONLY",
  witnesses:seen.size,authorization:"DENY"});
}
class IncidentCheckpointRegistry{
 constructor(guard){
  if(!(guard instanceof RemoteConflictQuarantine))deny("invalid incident history");
  this.guard=guard;this.db=guard.db;this.registerId=guard.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v215_checkpoints(
    revision INTEGER PRIMARY KEY CHECK(revision>0),
    incident_sequence INTEGER NOT NULL,
    incident_hash TEXT NOT NULL,previous_checkpoint TEXT NOT NULL,
    checkpoint_hash TEXT NOT NULL UNIQUE,
    checkpoint_json TEXT NOT NULL,signatures_json TEXT NOT NULL
  );`);
 }
 head(){
  const last=this.db.prepare("SELECT revision,checkpoint_hash FROM v215_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:last?.revision??0,
   hash:last?.checkpoint_hash??genesis(this.registerId)});
 }
 candidate(expectedPrevious,trust){
  hex(expectedPrevious);
  if(this.guard.registry.state().status!=="QUARANTINED")
   deny("checkpoint requires unresolved signed incident quarantine");
  const previous=this.head(),incident=this.guard.head();
  this.guard.audit(incident,trust);
  if(previous.hash!==expectedPrevious)deny("stale independently pinned checkpoint predecessor");
  const last=this.db.prepare("SELECT incident_sequence FROM v215_checkpoints ORDER BY revision DESC LIMIT 1").get();
  if(incident.sequence<= (last?.incident_sequence??0))
   deny("no new incident history since prior checkpoint");
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   revision:previous.revision+1,incidentSequence:incident.sequence,
   incidentHash:incident.hash,previousCheckpoint:previous.hash,authorization:"DENY"});
 }
 append(cp,signatures,signerTrust,incidentTrust,externalPreviousPin){
  const verified=verifyCheckpoint(cp,signatures,signerTrust);
  if(cp.registerId!==this.registerId||cp.previousCheckpoint!==hex(externalPreviousPin))
   deny("checkpoint register or external predecessor mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const expected=this.candidate(externalPreviousPin,incidentTrust);
   if(JSON.stringify(expected)!==JSON.stringify(cp))
    deny("checkpoint no longer corresponds to incident history");
   const head=checkpointHash(cp);
   this.db.prepare("INSERT INTO v215_checkpoints VALUES(?,?,?,?,?,?,?)")
    .run(cp.revision,cp.incidentSequence,cp.incidentHash,
     cp.previousCheckpoint,head,JSON.stringify(cp),JSON.stringify(signatures));
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_INCIDENT_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,checkpointHash:head,witnesses:verified.witnesses,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalPin,signerTrust,incidentTrust){
  if(!obj(externalPin))deny("missing independently retained checkpoint pin");
  const rows=this.db.prepare("SELECT * FROM v215_checkpoints ORDER BY revision").all();
  let prev=genesis(this.registerId),incidentSeq=0;
  for(let i=0;i<rows.length;i++){
   const r=rows[i],cp=JSON.parse(r.checkpoint_json);
   if(r.revision!==i+1||cp.revision!==r.revision||
      cp.registerId!==this.registerId||cp.previousCheckpoint!==prev||
      r.previous_checkpoint!==prev||r.incident_sequence!==cp.incidentSequence||
      r.incident_hash!==cp.incidentHash||
      cp.incidentSequence<=incidentSeq||r.checkpoint_hash!==checkpointHash(cp))
    deny("checkpoint lineage gap, mutation or rollback");
   verifyCheckpoint(cp,JSON.parse(r.signatures_json),signerTrust);
   prev=r.checkpoint_hash;incidentSeq=cp.incidentSequence;
  }
  if(externalPin.revision!==rows.length||hex(externalPin.hash)!==prev)
   deny("externally pinned checkpoint rollback or replacement");
  // Strong v214 revalidation: local incident chain must still equal last signed anchor.
  if(rows.length){
   const incident=this.guard.head();
   if(incident.sequence!==incidentSeq||
      incident.hash!==rows[rows.length-1].incident_hash)
    deny("signed checkpoint does not match local incident history");
   this.guard.audit(incident,incidentTrust);
  }
  return Object.freeze({verdict:"PINNED_INDEPENDENT_INCIDENT_CHECKPOINTS_ONLY",
   checkpoints:rows.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,bytes,checkpointHash,verifyCheckpoint,IncidentCheckpointRegistry};
