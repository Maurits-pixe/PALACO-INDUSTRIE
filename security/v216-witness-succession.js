"use strict";
// v216: fail-closed witness roster handover, four distinct Ed25519 signatures.
// Local succession cannot prove independently operated signers or external publication.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {IncidentCheckpointRegistry,verifyCheckpoint}=require("./v215-incident-checkpoints");
const DOMAIN="PALACO-INDUSTRIE/v216/independent-checkpoint-witness-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid hash");return v;}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function integer(n){if(!Number.isSafeInteger(n)||n<0)deny("invalid revision");return n;}
function sha(value){return createHash("sha256").update(value).digest("hex");}
function encoded(v){return Buffer.from(JSON.stringify(v),"utf8");}
function keys(trust){
 if(!obj(trust)||!Array.isArray(trust.witnesses)||trust.witnesses.length<2||
   trust.witnesses.length>16)deny("minimum two witnesses required");
 const named=new Map(),fingerprints=new Set();
 for(const w of trust.witnesses){
  if(!obj(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
   deny("invalid witness roster entry");
  const name=id(w.id);
  if(named.has(name))deny("duplicate witness identity");
  let key;
  try{key=createPublicKey(w.publicKeyPem);}catch{deny("malformed witness key");}
  if(key.asymmetricKeyType!=="ed25519")deny("witness key must be Ed25519");
  const fp=sha(key.export({format:"der",type:"spki"}));
  if(fingerprints.has(fp))deny("duplicate signing key material");
  named.set(name,{key,fp});fingerprints.add(fp);
 }
 return named;
}
function canonicalRoster(trust){
 const list=[...keys(trust)].map(([name,v])=>[name,v.fp]).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 return list;
}
function rosterDigest(trust){return sha(encoded([DOMAIN,"ROSTER",canonicalRoster(trust)]));}
function transitionBytes(t){
 if(!obj(t)||t.domain!==DOMAIN||t.authorization!=="DENY")
  deny("incorrect transition domain");
 return encoded([DOMAIN,"HANDOVER",id(t.registerId),integer(t.revision),
  hex(t.previousTransition),hex(t.checkpointHash),integer(t.checkpointRevision),
  hex(t.oldRoster),hex(t.newRoster),"DENY"]);
}
function genesis(registerId,initialTrust){
 return sha(encoded([DOMAIN,"GENESIS",id(registerId),rosterDigest(initialTrust)]));
}
function verifyQuorum(message,receipts,trust,side){
 const map=keys(trust);
 if(!Array.isArray(receipts)||receipts.length<2||receipts.length>map.size)
  deny("two separate "+side+" signatures required");
 const seen=new Set(),used=new Set();
 for(const item of receipts){
  if(!obj(item))deny("malformed rotation signature");
  const who=id(item.witnessId),entry=map.get(who);
  if(!entry||seen.has(who)||used.has(entry.fp))
   deny("duplicate or untrusted "+side+" witness");
  seen.add(who);used.add(entry.fp);
  if(typeof item.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(item.signature))
   deny("invalid rotation signature encoding");
  const sig=Buffer.from(item.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==item.signature||
     !verify(null,message,entry.key,sig))deny("invalid "+side+" rotation signature");
 }
}
function verifyHandover(transition,oldSignatures,newSignatures,oldTrust,newTrust,retired){
 const message=transitionBytes(transition);
 if(transition.oldRoster!==rosterDigest(oldTrust)||
    transition.newRoster!==rosterDigest(newTrust)||
    transition.oldRoster===transition.newRoster)
  deny("roster binding mismatch");
 const a=keys(oldTrust),b=keys(newTrust);
 for(const [name,v] of b){
  if(a.has(name)||[...a.values()].some(x=>x.fp===v.fp)||retired.has(v.fp))
   deny("rotated witness identity or retired key reused");
 }
 verifyQuorum(message,oldSignatures,oldTrust,"outgoing");
 verifyQuorum(message,newSignatures,newTrust,"incoming");
 return Object.freeze({verdict:"FOUR_SIGNED_WITNESS_HANDOVER_ONLY",authorization:"DENY"});
}
class WitnessSuccession{
 constructor(checkpoints,initialTrust){
  if(!(checkpoints instanceof IncidentCheckpointRegistry))deny("invalid v215 checkpoint registry");
  this.checkpoints=checkpoints;this.db=checkpoints.db;this.registerId=checkpoints.registerId;
  this.initialTrust=initialTrust;keys(initialTrust);
  this.db.exec(`CREATE TABLE IF NOT EXISTS v216_rotations(
   revision INTEGER PRIMARY KEY CHECK(revision>0),
   previous_transition TEXT NOT NULL,checkpoint_hash TEXT NOT NULL,
   checkpoint_revision INTEGER NOT NULL,
   transition_json TEXT NOT NULL,old_receipts_json TEXT NOT NULL,
   new_receipts_json TEXT NOT NULL,new_trust_json TEXT NOT NULL,
   transition_hash TEXT NOT NULL UNIQUE
  );`);
 }
 state(){
  const rows=this.db.prepare("SELECT * FROM v216_rotations ORDER BY revision").all();
  let current=this.initialTrust,previous=genesis(this.registerId,current),retired=new Set();
  let revision=0,lastCheckpointRevision=0;
  for(const row of rows){
   const t=JSON.parse(row.transition_json),newTrust=JSON.parse(row.new_trust_json);
   if(row.revision!==revision+1||t.revision!==row.revision||
      t.registerId!==this.registerId||t.previousTransition!==previous||
      row.previous_transition!==previous||
      row.checkpoint_hash!==t.checkpointHash||
      row.checkpoint_revision!==t.checkpointRevision||
      row.transition_hash!==sha(transitionBytes(t))||
      t.checkpointRevision<lastCheckpointRevision)
    deny("succession rollback or mutated transition");
   verifyHandover(t,JSON.parse(row.old_receipts_json),JSON.parse(row.new_receipts_json),
    current,newTrust,retired);
   for(const v of keys(current).values())retired.add(v.fp);
   current=newTrust;previous=row.transition_hash;revision++;
   lastCheckpointRevision=t.checkpointRevision;
  }
  return {trust:current,head:Object.freeze({revision,hash:previous}),
   retired,checkpointRevision:lastCheckpointRevision};
 }
 candidate(newTrust,externalPreviousHead,externalCheckpointPin,incidentTrust){
  const state=this.state();
  if(!obj(externalPreviousHead)||externalPreviousHead.revision!==state.head.revision||
    externalPreviousHead.hash!==state.head.hash)deny("external succession predecessor mismatch");
  if(!obj(externalCheckpointPin)||externalCheckpointPin.revision!==this.checkpoints.head().revision||
    externalCheckpointPin.hash!==this.checkpoints.head().hash||
    externalCheckpointPin.revision<1)deny("external checkpoint pin mismatch");
  // Existing signed v215 history is validated with its original trust.
  // v215 currently has no per-revision roster, so do not claim new-roster
  // checkpoint issuance from this v216 module.
  this.checkpoints.audit(externalCheckpointPin,this.initialTrust,incidentTrust);
  if(state.head.revision!==0)deny("further rotation requires per-epoch checkpoint trust integration");
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   revision:state.head.revision+1,previousTransition:state.head.hash,
   checkpointHash:externalCheckpointPin.hash,checkpointRevision:externalCheckpointPin.revision,
   oldRoster:rosterDigest(state.trust),newRoster:rosterDigest(newTrust),authorization:"DENY"});
 }
 append(transition,oldReceipts,newReceipts,newTrust,externalPreviousHead,
    externalCheckpointPin,incidentTrust){
  const state=this.state();
  if(state.head.revision!==0)deny("further rotation requires per-epoch checkpoint trust integration");
  verifyHandover(transition,oldReceipts,newReceipts,state.trust,newTrust,state.retired);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const expected=this.candidate(newTrust,externalPreviousHead,externalCheckpointPin,incidentTrust);
   if(JSON.stringify(expected)!==JSON.stringify(transition))
    deny("stale signed witness handover");
   const head=sha(transitionBytes(transition));
   this.db.prepare("INSERT INTO v216_rotations VALUES(?,?,?,?,?,?,?,?,?)")
    .run(transition.revision,transition.previousTransition,transition.checkpointHash,
      transition.checkpointRevision,JSON.stringify(transition),
      JSON.stringify(oldReceipts),JSON.stringify(newReceipts),
      JSON.stringify(newTrust),head);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_WITNESS_SUCCESSION_ARCHIVED_ONLY",
     revision:transition.revision,hash:head,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalSuccessionPin,externalCheckpointPin,incidentTrust){
  const s=this.state();
  if(!obj(externalSuccessionPin)||externalSuccessionPin.revision!==s.head.revision||
      externalSuccessionPin.hash!==s.head.hash)
   deny("externally pinned succession rollback or replacement");
  if(s.head.revision>0){
   const last=this.db.prepare("SELECT * FROM v216_rotations ORDER BY revision DESC LIMIT 1").get();
   if(last.checkpoint_hash!==externalCheckpointPin.hash||
      last.checkpoint_revision!==externalCheckpointPin.revision)
    deny("checkpoint bound to succession changed");
  }
  this.checkpoints.audit(externalCheckpointPin,this.initialTrust,incidentTrust);
  return Object.freeze({verdict:"PINNED_WITNESS_SUCCESSION_HISTORY_ONLY",
    rotations:s.head.revision,authorization:"DENY"});
 }
}
module.exports={DOMAIN,keys,rosterDigest,transitionBytes,genesis,verifyHandover,WitnessSuccession};
