"use strict";
// v229 historical succession of v228 reconciliation-checkpoint witnesses.
// It attests already signed v228 checkpoints, never silently reauthorizes v228 issuance.
const {createHash}=require("node:crypto");
const {keys}=require("./v216-witness-succession");
const {quorum}=require("./v223-recovery-witness-succession");
const {IndependentReconciliationCheckpoints,rosterDigest:checkpointRoster}=
 require("./v228-reconciliation-checkpoint-witnesses");
const DOMAIN="PALACO-INDUSTRIE/v229/reconciliation-witness-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid hash");return v;}
function num(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid historical generation");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,initialTrust){
 return sha(enc([DOMAIN,"GENESIS",id(registerId),checkpointRoster(initialTrust)]));
}
function bytes(entry){
 if(!obj(entry)||entry.domain!==DOMAIN||entry.authorization!=="DENY")
  deny("incorrect recovery witness succession domain");
 return enc([DOMAIN,"ROTATE",id(entry.registerId),num(entry.generation),
  hex(entry.predecessor),num(entry.checkpointRevision),hex(entry.checkpointHash),
  hex(entry.conflictHash),hex(entry.outgoingRoster),hex(entry.incomingRoster),"DENY"]);
}
function attestBytes(entry){
 if(!obj(entry)||entry.domain!==DOMAIN||entry.authorization!=="DENY")
  deny("incorrect generation attestation domain");
 return enc([DOMAIN,"GENERATION_ATTESTATION",id(entry.registerId),
  num(entry.generation),hex(entry.transitionHash),num(entry.checkpointRevision),
  hex(entry.checkpointHash),hex(entry.conflictHash),hex(entry.witnessRoster),"DENY"]);
}
function verifyTransition(entry,departing,incoming,oldTrust,newTrust,retiredNames,retiredKeys){
 const old=keys(oldTrust),fresh=keys(newTrust);
 if(entry.outgoingRoster!==checkpointRoster(oldTrust)||
    entry.incomingRoster!==checkpointRoster(newTrust)||
    entry.outgoingRoster===entry.incomingRoster)
  deny("rotated reconciliation signer roster hash mismatch");
 for(const [name,value] of fresh){
  if(old.has(name)||retiredNames.has(name)||retiredKeys.has(value.fp)||
    [...old.values()].some(v=>v.fp===value.fp))
   deny("historically retired reconciliation witness identity or signing key reused");
 }
 quorum(bytes(entry),departing,oldTrust,"departing recovery");
 quorum(bytes(entry),incoming,newTrust,"incoming recovery");
 return true;
}
class ReconciliationWitnessSuccession{
 constructor(checkpoints,initialTrust){
  if(!(checkpoints instanceof IndependentReconciliationCheckpoints))
   deny("v228 signed reconciliation checkpoints required");
  this.checkpoints=checkpoints;this.db=checkpoints.db;
  this.registerId=checkpoints.registerId;
  this.initialTrust=JSON.parse(JSON.stringify(initialTrust));
  keys(this.initialTrust);
  this.db.exec(`CREATE TABLE IF NOT EXISTS v229_transitions(
   generation INTEGER PRIMARY KEY CHECK(generation>0),
   transition_json TEXT NOT NULL,departing_signatures TEXT NOT NULL,
   incoming_signatures TEXT NOT NULL,new_trust_json TEXT NOT NULL,
   transition_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v229_attestations(
   generation INTEGER PRIMARY KEY CHECK(generation>0),
   attestation_json TEXT NOT NULL,signatures_json TEXT NOT NULL,
   attestation_hash TEXT NOT NULL UNIQUE
  );`);
 }
 state(){
  const rows=this.db.prepare("SELECT * FROM v229_transitions ORDER BY generation").all();
  let active=this.initialTrust,previous=genesis(this.registerId,active),generation=0;
  let lastCheckpoint=0,lastConflict=null;
  const retiredNames=new Set(),retiredKeys=new Set(),rosters=[active];
  for(const row of rows){
   const entry=JSON.parse(row.transition_json);
   const newTrust=JSON.parse(row.new_trust_json);
   if(row.generation!==generation+1||entry.generation!==row.generation||
     entry.registerId!==this.registerId||entry.predecessor!==previous||
     row.transition_hash!==sha(bytes(entry))||
     entry.checkpointRevision<lastCheckpoint||
     (lastConflict!==null&&entry.conflictHash!==lastConflict))
    deny("historical reconciliation witness succession chain altered");
   verifyTransition(entry,JSON.parse(row.departing_signatures),
    JSON.parse(row.incoming_signatures),active,newTrust,retiredNames,retiredKeys);
   const checkpoint=this.db.prepare("SELECT * FROM v228_checkpoints WHERE revision=?")
    .get(entry.checkpointRevision);
   if(!checkpoint||checkpoint.checkpoint_hash!==entry.checkpointHash||
     JSON.parse(checkpoint.checkpoint_json).conflictHash!==entry.conflictHash)
    deny("rotated witness transition loses historical signed checkpoint or conflict");
   for(const [name,value] of keys(active)){
    retiredNames.add(name);retiredKeys.add(value.fp);
   }
   previous=row.transition_hash;generation++;
   lastCheckpoint=entry.checkpointRevision;
   lastConflict=entry.conflictHash;active=newTrust;rosters.push(newTrust);
  }
  return {head:Object.freeze({generation,hash:previous}),active,rosters,
   retiredNames,retiredKeys,lastCheckpoint,lastConflict};
 }
 _attestations(state){
  const rows=this.db.prepare("SELECT * FROM v229_attestations ORDER BY generation").all();
  if(rows.length!==state.head.generation)
   deny("missing signed reconciliation witness generation attestation");
  for(let i=0;i<rows.length;i++){
   const row=rows[i],a=JSON.parse(row.attestation_json);
   const transition=this.db.prepare("SELECT * FROM v229_transitions WHERE generation=?")
    .get(i+1);
   const t=transition&&JSON.parse(transition.transition_json);
   const checkpoint=this.db.prepare("SELECT * FROM v228_checkpoints WHERE revision=?")
    .get(a.checkpointRevision);
   if(row.generation!==i+1||a.generation!==i+1||
      a.registerId!==this.registerId||
      a.transitionHash!==transition?.transition_hash||
      a.checkpointRevision!==t?.checkpointRevision||
      a.checkpointHash!==t?.checkpointHash||
      a.conflictHash!==t?.conflictHash||
      a.witnessRoster!==checkpointRoster(state.rosters[i+1])||
      !checkpoint||checkpoint.checkpoint_hash!==a.checkpointHash||
      row.attestation_hash!==sha(attestBytes(a)))
    deny("historical signed reconciliation generation attestation altered");
   quorum(attestBytes(a),JSON.parse(row.signatures_json),state.rosters[i+1],
    "reconciliation generation");
  }
  return rows;
 }
 candidate(newTrust,externalPrevious,checkpointPin,publicationTrust,anchors){
  const state=this.state();this._attestations(state);
  this.checkpoints._separation(state.active,publicationTrust,anchors);
  this.checkpoints._separation(newTrust,publicationTrust,anchors);
  if(!obj(externalPrevious)||externalPrevious.generation!==state.head.generation||
     externalPrevious.hash!==state.head.hash)
   deny("externally pinned reconciliation witness predecessor mismatch");
  if(!obj(checkpointPin)||checkpointPin.revision<1||
     checkpointPin.revision!==this.checkpoints.head().revision||
     checkpointPin.hash!==this.checkpoints.head().hash)
   deny("externally pinned v228 signed checkpoint mismatch");
  this.checkpoints.audit(checkpointPin,this.initialTrust,publicationTrust,anchors);
  const old=this.db.prepare("SELECT checkpoint_json FROM v228_checkpoints WHERE revision=?")
   .get(checkpointPin.revision);
  const cp=JSON.parse(old.checkpoint_json);
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   generation:state.head.generation+1,predecessor:state.head.hash,
   checkpointRevision:checkpointPin.revision,checkpointHash:checkpointPin.hash,
   conflictHash:cp.conflictHash,
   outgoingRoster:checkpointRoster(state.active),
   incomingRoster:checkpointRoster(newTrust),authorization:"DENY"});
 }
 append(transition,departing,incoming,newTrust,attestation,attestSignatures,
   externalPrevious,checkpointPin,publicationTrust,anchors){
  const state=this.state();this._attestations(state);
  verifyTransition(transition,departing,incoming,state.active,newTrust,
   state.retiredNames,state.retiredKeys);
  const expected=this.candidate(newTrust,externalPrevious,checkpointPin,
   publicationTrust,anchors);
  if(JSON.stringify(transition)!==JSON.stringify(expected))
   deny("stale signed reconciliation witness handover");
  const att={domain:DOMAIN,registerId:this.registerId,
   generation:transition.generation,transitionHash:sha(bytes(transition)),
   checkpointRevision:transition.checkpointRevision,
   checkpointHash:transition.checkpointHash,conflictHash:transition.conflictHash,
   witnessRoster:checkpointRoster(newTrust),authorization:"DENY"};
  if(JSON.stringify(attestation)!==JSON.stringify(att))
   deny("generation attestation does not match signed handover");
  quorum(attestBytes(attestation),attestSignatures,newTrust,"reconciliation generation");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.state();
   if(fresh.head.hash!==externalPrevious.hash||
      fresh.head.generation!==externalPrevious.generation||
      this.checkpoints.head().hash!==checkpointPin.hash)
    deny("concurrent witness succession or checkpoint change");
   const hash=sha(bytes(transition));
   this.db.prepare("INSERT INTO v229_transitions VALUES(?,?,?,?,?,?)")
    .run(transition.generation,JSON.stringify(transition),
     JSON.stringify(departing),JSON.stringify(incoming),
     JSON.stringify(newTrust),hash);
   this.db.prepare("INSERT INTO v229_attestations VALUES(?,?,?,?)")
    .run(att.generation,JSON.stringify(attestation),
     JSON.stringify(attestSignatures),sha(attestBytes(att)));
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_RECONCILIATION_WITNESS_HANDOVER_ARCHIVED_ONLY",
    generation:transition.generation,hash,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalHead,checkpointPin,publicationTrust,anchors){
  const state=this.state();
  const attestations=this._attestations(state);
  this.checkpoints._separation(state.active,publicationTrust,anchors);
  this.checkpoints.audit(checkpointPin,this.initialTrust,publicationTrust,anchors);
  if(!obj(externalHead)||externalHead.generation!==state.head.generation||
     externalHead.hash!==state.head.hash)
   deny("externally pinned reconciliation witness succession rollback");
  if(state.lastCheckpoint>checkpointPin.revision)
   deny("historical reconciliation witness checkpoint pin rollback");
  return Object.freeze({verdict:"HISTORICAL_RECONCILIATION_WITNESS_SUCCESSION_VERIFIED_ONLY",
   generations:attestations.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,bytes,attestBytes,verifyTransition,
 ReconciliationWitnessSuccession};
