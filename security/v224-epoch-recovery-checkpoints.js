"use strict";
// v224 — generation-specific signed recovery checkpoint evidence.
// v222's original signing format is immutable: v224 is a distinct ledger.
const {createHash}=require("node:crypto");
const {RecoveryWitnessSuccession,quorum}=require("./v223-recovery-witness-succession");
const {rosterDigest,NO_QUARANTINE}=require("./v222-recovery-checkpoint-witnesses");
const DOMAIN="PALACO-INDUSTRIE/v224/epoch-aware-recovery-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(x){throw new Error("DENY: "+x);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid recovery register identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid historical digest");return v;}
function num(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid checkpoint counter");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,v222Hash){
 return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v222Hash)]));
}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("invalid epoch checkpoint domain");
 return enc([DOMAIN,"RECOVERY_EPOCH_CHECKPOINT",id(cp.registerId),num(cp.revision),
  hex(cp.previousCheckpoint),num(cp.generation),hex(cp.transitionHash),
  hex(cp.attestationHash),hex(cp.signerRoster),num(cp.v222Revision),
  hex(cp.v222Hash),num(cp.recoverySequence),hex(cp.recoveryHash),
  num(cp.publicationSequence),hex(cp.publicationHash),
  hex(cp.quarantineHash),"DENY"]);
}
class EpochRecoveryCheckpoints{
 constructor(succession){
  if(!(succession instanceof RecoveryWitnessSuccession))
   deny("authenticated v223 recovery signer succession required");
  this.succession=succession;this.checkpoints=succession.checkpoints;
  this.db=succession.db;this.registerId=succession.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v224_checkpoints(
   revision INTEGER PRIMARY KEY CHECK(revision>0),
   generation INTEGER NOT NULL UNIQUE CHECK(generation>0),
   checkpoint_json TEXT NOT NULL,signatures_json TEXT NOT NULL,
   checkpoint_hash TEXT NOT NULL UNIQUE
  );`);
 }
 head(v222Pin){
  const row=this.db.prepare("SELECT revision,checkpoint_hash FROM v224_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:row?.revision??0,
   hash:row?.checkpoint_hash??genesis(this.registerId,v222Pin.hash)});
 }
 _verified(v223Pin,v222Pin,receiptTrust,pins){
  this.succession.audit(v223Pin,v222Pin,receiptTrust,pins);
  const state=this.succession.state();
  if(state.head.generation<1)deny("no authenticated rotated recovery witness generation");
  this.succession._attestations(state);
  return state;
 }
 _generation(state,generation){
  if(!Number.isSafeInteger(generation)||generation<1||generation>state.head.generation)
   deny("unknown historical signer generation");
  const transition=this.db.prepare(
   "SELECT transition_hash FROM v223_transitions WHERE generation=?").get(generation);
  const attestation=this.db.prepare(
   "SELECT attestation_hash FROM v223_attestations WHERE generation=?").get(generation);
  if(!transition||!attestation)deny("missing signed witness generation evidence");
  return {trust:state.rosters[generation],transition:transition.transition_hash,
   attestation:attestation.attestation_hash};
 }
 _evidence(receiptTrust,pins){
  const snap=this.checkpoints._snapshot(receiptTrust,pins);
  return {recoverySequence:snap.r.sequence,recoveryHash:snap.r.hash,
   publicationSequence:snap.publication.sequence,publicationHash:snap.publication.hash,
   quarantineHash:snap.quarantine};
 }
 candidate(externalPrevious,v223Pin,v222Pin,receiptTrust,pins){
  const state=this._verified(v223Pin,v222Pin,receiptTrust,pins);
  const current=this.head(v222Pin);
  if(!obj(externalPrevious)||externalPrevious.revision!==current.revision||
     externalPrevious.hash!==current.hash)
   deny("pinned v224 predecessor mismatch");
  const generation=current.revision+1;
  if(generation>state.head.generation)
   deny("new witness generation required for next recovery checkpoint");
  if(generation!==state.head.generation)
   deny("retroactive recovery checkpoint issuance by retired generation forbidden");
  const keys=this._generation(state,generation);
  this.checkpoints._keySeparation(keys.trust,receiptTrust);
  const snapshot=this._evidence(receiptTrust,pins);
  if(snapshot.recoverySequence===0&&snapshot.quarantineHash===NO_QUARANTINE)
   deny("no recovered signed evidence to attest");
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,revision:generation,
   previousCheckpoint:current.hash,generation,
   transitionHash:keys.transition,attestationHash:keys.attestation,
   signerRoster:rosterDigest(keys.trust),v222Revision:v222Pin.revision,
   v222Hash:v222Pin.hash,...snapshot,authorization:"DENY"});
 }
 append(cp,signatures,externalPrevious,v223Pin,v222Pin,receiptTrust,pins){
  const state=this._verified(v223Pin,v222Pin,receiptTrust,pins);
  const trusted=this._generation(state,cp.generation);
  if(cp.signerRoster!==rosterDigest(trusted.trust))
   deny("recovery epoch signer roster mismatch");
  quorum(bytes(cp),signatures,trusted.trust,"epoch checkpoint");
  const expected=this.candidate(externalPrevious,v223Pin,v222Pin,receiptTrust,pins);
  if(JSON.stringify(expected)!==JSON.stringify(cp))
   deny("stale epoch recovery checkpoint or wrong historical signer");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.head(v222Pin),updated=this._evidence(receiptTrust,pins);
   if(fresh.revision!==externalPrevious.revision||
      fresh.hash!==externalPrevious.hash||
      updated.recoveryHash!==cp.recoveryHash||
      updated.publicationHash!==cp.publicationHash||
      updated.quarantineHash!==cp.quarantineHash||
      this.succession.state().head.hash!==v223Pin.hash||
      this.checkpoints.head().hash!==v222Pin.hash)
    deny("concurrent recovery checkpoint change");
   const hash=sha(bytes(cp));
   this.db.prepare("INSERT INTO v224_checkpoints VALUES(?,?,?,?,?)")
    .run(cp.revision,cp.generation,JSON.stringify(cp),JSON.stringify(signatures),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"EPOCH_SIGNED_RECOVERY_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,generation:cp.generation,hash,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead,v223Pin,v222Pin,receiptTrust,pins){
  const state=this._verified(v223Pin,v222Pin,receiptTrust,pins);
  const current=this._evidence(receiptTrust,pins);
  const records=this.db.prepare("SELECT * FROM v224_checkpoints ORDER BY revision").all();
  let predecessor=genesis(this.registerId,v222Pin.hash),previousQuarantine=NO_QUARANTINE;
  let previousRecovery=0,previousPublication=0;
  for(let i=0;i<records.length;i++){
   const row=records[i],cp=JSON.parse(row.checkpoint_json);
   const generation=this._generation(state,cp.generation);
   if(row.revision!==i+1||row.generation!==i+1||
      cp.revision!==row.revision||cp.generation!==row.generation||
      cp.registerId!==this.registerId||cp.previousCheckpoint!==predecessor||
      cp.transitionHash!==generation.transition||
      cp.attestationHash!==generation.attestation||
      cp.signerRoster!==rosterDigest(generation.trust)||
      cp.v222Revision!==v222Pin.revision||cp.v222Hash!==v222Pin.hash||
      cp.recoverySequence<previousRecovery||
      cp.publicationSequence<previousPublication||
      cp.recoverySequence>current.recoverySequence||
      cp.publicationSequence>current.publicationSequence||
      cp.recoveryHash!==this.checkpoints._recoveryAt(cp.recoverySequence)||
      cp.publicationHash!==this.checkpoints._publicationAt(
       cp.publicationSequence,pins,receiptTrust)||
      row.checkpoint_hash!==sha(bytes(cp)))
    deny("historical epoch recovery checkpoint lineage invalid");
   if(previousQuarantine!==NO_QUARANTINE&&cp.quarantineHash!==previousQuarantine)
    deny("historical recovery quarantine was removed");
   if(cp.quarantineHash!==NO_QUARANTINE&&cp.quarantineHash!==current.quarantineHash)
    deny("historical signed recovery quarantine missing");
   this.checkpoints._keySeparation(generation.trust,receiptTrust);
   quorum(bytes(cp),JSON.parse(row.signatures_json),generation.trust,"epoch checkpoint");
   previousQuarantine=cp.quarantineHash;
   previousRecovery=cp.recoverySequence;previousPublication=cp.publicationSequence;
   predecessor=row.checkpoint_hash;
  }
  if(!obj(externalHead)||externalHead.revision!==records.length||
     externalHead.hash!==predecessor)
   deny("externally pinned epoch recovery checkpoint rollback");
  if(records.length){
   const last=JSON.parse(records.at(-1).checkpoint_json);
   if(last.recoveryHash!==current.recoveryHash||
      last.publicationHash!==current.publicationHash||
      last.quarantineHash!==current.quarantineHash)
    deny("latest epoch recovery checkpoint does not cover current signed evidence");
  }
  return Object.freeze({verdict:"HISTORICAL_EPOCH_RECOVERY_CHECKPOINTS_VERIFIED_ONLY",
   checkpoints:records.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,bytes,EpochRecoveryCheckpoints};
