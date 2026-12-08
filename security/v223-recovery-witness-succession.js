"use strict";
// v223: four-signature recovery-witness succession, with historical per-generation
// attestations over already-issued v222 recovery checkpoints.
// The underlying v222 checkpoint writer retains its original signer roster.
const {createHash,verify}=require("node:crypto");
const {IndependentRecoveryCheckpoints,rosterDigest:recoveryRoster}=require("./v222-recovery-checkpoint-witnesses");
const {keys}=require("./v216-witness-succession");
const DOMAIN="PALACO-INDUSTRIE/v223/recovery-witness-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(x){throw new Error("DENY: "+x);}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function hex(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid SHA-256 anchor");return x;}
function num(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function encoded(x){return Buffer.from(JSON.stringify(x),"utf8");}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function genesis(registerId,base){return sha(encoded([DOMAIN,"GENESIS",id(registerId),recoveryRoster(base)]));}
function bytes(entry){
 if(!obj(entry)||entry.domain!==DOMAIN||entry.authorization!=="DENY")
  deny("incorrect recovery succession domain");
 return encoded([DOMAIN,"TRANSITION",id(entry.registerId),num(entry.generation),
  hex(entry.predecessor),num(entry.checkpointRevision),hex(entry.checkpointHash),
  hex(entry.outgoingRoster),hex(entry.incomingRoster),"DENY"]);
}
function attestBytes(entry){
 if(!obj(entry)||entry.domain!==DOMAIN||entry.authorization!=="DENY")
  deny("invalid new-generation attestation");
 return encoded([DOMAIN,"ATTESTATION",id(entry.registerId),num(entry.generation),
  hex(entry.transitionHash),num(entry.checkpointRevision),hex(entry.checkpointHash),
  hex(entry.witnessRoster),"DENY"]);
}
function quorum(message,receipts,trust,side){
 const map=keys(trust);
 if(!Array.isArray(receipts)||receipts.length<2||receipts.length>map.size)
  deny("two separate "+side+" signatures required");
 const seen=new Set();
 for(const r of receipts){
  if(!obj(r)||typeof r.witnessId!=="string"||!map.has(r.witnessId)||seen.has(r.witnessId))
   deny("untrusted or duplicate "+side+" signer");
  seen.add(r.witnessId);
  if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))
   deny("invalid "+side+" signature encoding");
  const sig=Buffer.from(r.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==r.signature||
    !verify(null,message,map.get(r.witnessId).key,sig))
   deny("invalid "+side+" signature");
 }
 return seen.size;
}
function verifyTransition(entry,oldSigs,newSigs,oldTrust,newTrust,retiredNames,retiredKeys){
 const old=keys(oldTrust),fresh=keys(newTrust);
 if(entry.outgoingRoster!==recoveryRoster(oldTrust)||
    entry.incomingRoster!==recoveryRoster(newTrust)||
    entry.outgoingRoster===entry.incomingRoster)
  deny("recovery witness roster digest mismatch");
 for(const [name,value] of fresh){
  if(old.has(name)||retiredNames.has(name)||retiredKeys.has(value.fp)||
      [...old.values()].some(v=>v.fp===value.fp))
   deny("retired recovery signer identity or key reuse");
 }
 quorum(bytes(entry),oldSigs,oldTrust,"outgoing");
 quorum(bytes(entry),newSigs,newTrust,"incoming");
 return true;
}
class RecoveryWitnessSuccession{
 constructor(checkpoints,initialTrust){
  if(!(checkpoints instanceof IndependentRecoveryCheckpoints))
   deny("v222 recovery checkpoints required");
  this.checkpoints=checkpoints;this.db=checkpoints.db;this.registerId=checkpoints.registerId;
  this.initialTrust=JSON.parse(JSON.stringify(initialTrust));keys(this.initialTrust);
  this.db.exec(`CREATE TABLE IF NOT EXISTS v223_transitions(
   generation INTEGER PRIMARY KEY CHECK(generation>0),
   transition_json TEXT NOT NULL,old_signatures TEXT NOT NULL,
   new_signatures TEXT NOT NULL,new_trust_json TEXT NOT NULL,
   transition_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v223_attestations(
   generation INTEGER PRIMARY KEY CHECK(generation>0),
   attestation_json TEXT NOT NULL,signatures_json TEXT NOT NULL,
   attestation_hash TEXT NOT NULL UNIQUE
  );`);
 }
 _separation(trust,receiptTrust){
  this.checkpoints._keySeparation(trust,receiptTrust);
 }
 state(){
  const rows=this.db.prepare("SELECT * FROM v223_transitions ORDER BY generation").all();
  let active=this.initialTrust,head=genesis(this.registerId,active),generation=0;
  let lastCheckpointRevision=0,lastCheckpointHash=null;
  const retiredNames=new Set(),retiredKeys=new Set(),rosters=[active];
  for(const row of rows){
   const entry=JSON.parse(row.transition_json),newTrust=JSON.parse(row.new_trust_json);
   if(row.generation!==generation+1||entry.generation!==row.generation||
      entry.registerId!==this.registerId||entry.predecessor!==head||
      row.transition_hash!==sha(bytes(entry))||
      entry.checkpointRevision<lastCheckpointRevision)
    deny("historical recovery witness succession gap or rollback");
   verifyTransition(entry,JSON.parse(row.old_signatures),
    JSON.parse(row.new_signatures),active,newTrust,retiredNames,retiredKeys);
   const ck=this.db.prepare("SELECT checkpoint_hash FROM v222_checkpoints WHERE revision=?")
    .get(entry.checkpointRevision);
   if(!ck||ck.checkpoint_hash!==entry.checkpointHash)
    deny("recovery witness handover loses signed v222 checkpoint");
   for(const [name,v] of keys(active)){retiredNames.add(name);retiredKeys.add(v.fp);}
   head=row.transition_hash;generation++;active=newTrust;rosters.push(newTrust);
   lastCheckpointRevision=entry.checkpointRevision;
   lastCheckpointHash=entry.checkpointHash;
  }
  return {head:Object.freeze({generation,hash:head}),
    active,rosters,retiredNames,retiredKeys,lastCheckpointRevision,lastCheckpointHash};
 }
 _attestations(state){
  const rows=this.db.prepare("SELECT * FROM v223_attestations ORDER BY generation").all();
  if(rows.length!==state.head.generation)deny("missing historical generation attestation");
  for(let i=0;i<rows.length;i++){
   const row=rows[i],a=JSON.parse(row.attestation_json);
   const t=this.db.prepare("SELECT transition_hash FROM v223_transitions WHERE generation=?")
    .get(row.generation);
   if(row.generation!==i+1||a.generation!==row.generation||
      a.registerId!==this.registerId||a.transitionHash!==t?.transition_hash||
      a.witnessRoster!==recoveryRoster(state.rosters[i+1])||
      row.attestation_hash!==sha(attestBytes(a)))
    deny("historical witness generation attestation altered");
   const cp=this.db.prepare("SELECT checkpoint_hash FROM v222_checkpoints WHERE revision=?")
     .get(a.checkpointRevision);
   if(!cp||cp.checkpoint_hash!==a.checkpointHash)
    deny("historical generation checkpoint anchor lost");
   quorum(attestBytes(a),JSON.parse(row.signatures_json),state.rosters[i+1],"generation");
  }
  return rows;
 }
 candidate(newTrust,externalPrevious,checkpointPin,receiptTrust,pins){
  const s=this.state();this._attestations(s);this._separation(s.active,receiptTrust);
  this._separation(newTrust,receiptTrust);
  if(!obj(externalPrevious)||s.head.generation!==externalPrevious.generation||
    s.head.hash!==externalPrevious.hash)deny("pinned recovery succession predecessor mismatch");
  if(!obj(checkpointPin)||checkpointPin.revision<1||
      checkpointPin.revision!==this.checkpoints.head().revision||
      checkpointPin.hash!==this.checkpoints.head().hash)
   deny("independently retained v222 checkpoint pin mismatch");
  this.checkpoints.audit(checkpointPin,this.initialTrust,receiptTrust,pins);
  // Only an initial v222 signing roster is used by v222 itself. Future v223
  // generations can attest existing v222 history, not issue newly rotated v222.
  const next=s.head.generation+1;
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,generation:next,
   predecessor:s.head.hash,checkpointRevision:checkpointPin.revision,
   checkpointHash:checkpointPin.hash,outgoingRoster:recoveryRoster(s.active),
   incomingRoster:recoveryRoster(newTrust),authorization:"DENY"});
 }
 append(transition,oldSigs,newSigs,newTrust,attestation,attestationSigs,
    externalPrevious,checkpointPin,receiptTrust,pins){
  const state=this.state();
  verifyTransition(transition,oldSigs,newSigs,state.active,newTrust,
    state.retiredNames,state.retiredKeys);
  const expected=this.candidate(newTrust,externalPrevious,checkpointPin,receiptTrust,pins);
  if(JSON.stringify(transition)!==JSON.stringify(expected))
   deny("stale signed recovery signer transition");
  const expectedAtt={domain:DOMAIN,registerId:this.registerId,
   generation:transition.generation,transitionHash:sha(bytes(transition)),
   checkpointRevision:transition.checkpointRevision,
   checkpointHash:transition.checkpointHash,
   witnessRoster:recoveryRoster(newTrust),authorization:"DENY"};
  if(JSON.stringify(attestation)!==JSON.stringify(expectedAtt))
   deny("generation attestation does not bind transition");
  quorum(attestBytes(attestation),attestationSigs,newTrust,"generation");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.state();
   if(fresh.head.hash!==externalPrevious.hash||fresh.head.generation!==externalPrevious.generation||
      this.checkpoints.head().hash!==checkpointPin.hash)
    deny("concurrent recovery signer history change");
   const hash=sha(bytes(transition));
   this.db.prepare("INSERT INTO v223_transitions VALUES(?,?,?,?,?,?)")
    .run(transition.generation,JSON.stringify(transition),
     JSON.stringify(oldSigs),JSON.stringify(newSigs),JSON.stringify(newTrust),hash);
   this.db.prepare("INSERT INTO v223_attestations VALUES(?,?,?,?)")
    .run(attestation.generation,JSON.stringify(attestation),
     JSON.stringify(attestationSigs),sha(attestBytes(attestation)));
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_RECOVERY_WITNESS_HANDOVER_ARCHIVED_ONLY",
    generation:transition.generation,hash,authorization:"DENY"});
  }catch(err){this.db.exec("ROLLBACK");throw err;}
 }
 audit(externalSuccessionHead,checkpointPin,receiptTrust,pins){
  const state=this.state(),attestations=this._attestations(state);
  this._separation(state.active,receiptTrust);
  this.checkpoints.audit(checkpointPin,this.initialTrust,receiptTrust,pins);
  if(!obj(externalSuccessionHead)||
     externalSuccessionHead.generation!==state.head.generation||
     externalSuccessionHead.hash!==state.head.hash)
   deny("externally pinned recovery witness succession rollback");
  if(state.head.generation&&
     (state.lastCheckpointRevision>checkpointPin.revision||
      state.lastCheckpointHash!==this.db.prepare(
       "SELECT checkpoint_hash FROM v222_checkpoints WHERE revision=?")
       .get(state.lastCheckpointRevision)?.checkpoint_hash))
   deny("retained checkpoint evidence inconsistent with historical rotation");
  return Object.freeze({verdict:"HISTORICAL_RECOVERY_WITNESS_SUCCESSION_VERIFIED_ONLY",
   generations:attestations.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,bytes,attestBytes,verifyTransition,quorum,RecoveryWitnessSuccession};
