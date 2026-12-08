"use strict";
// v230: distinct checkpoint ledger signed by authenticated active v229 witness generations.
// The original v228 checkpoint ledger remains immutable and uses its historical roster.
const {createHash}=require("node:crypto");
const {ReconciliationWitnessSuccession}=require("./v229-reconciliation-witness-succession");
const {rosterDigest,verifyQuorum,NO_CONFLICT}=require("./v228-reconciliation-checkpoint-witnesses");
const DOMAIN="PALACO-INDUSTRIE/v230/epoch-reconciliation-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid register identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid checkpoint digest");return v;}
function seq(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid sequence");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,v228Hash){return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v228Hash)]));}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("incorrect epoch reconciliation checkpoint domain");
 return enc([DOMAIN,"CHECKPOINT",id(cp.registerId),seq(cp.revision),
  hex(cp.predecessor),seq(cp.generation),hex(cp.transitionHash),
  hex(cp.attestationHash),hex(cp.signerRoster),seq(cp.v228Revision),
  hex(cp.v228Hash),seq(cp.reconciliationSequence),hex(cp.reconciliationHash),
  hex(cp.conflictHash),seq(cp.publicationSequence),hex(cp.publicationHash),
  "DENY"]);
}
class EpochReconciliationCheckpoints{
 constructor(succession){
  if(!(succession instanceof ReconciliationWitnessSuccession))
   deny("authenticated v229 witness succession required");
  this.succession=succession;this.checkpoints=succession.checkpoints;
  this.db=succession.db;this.registerId=succession.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v230_checkpoints(
   revision INTEGER PRIMARY KEY CHECK(revision>0),
   generation INTEGER NOT NULL UNIQUE CHECK(generation>0),
   checkpoint_json TEXT NOT NULL,
   signatures_json TEXT NOT NULL,
   checkpoint_hash TEXT NOT NULL UNIQUE
  );`);
 }
 head(v228Pin){
  if(!obj(v228Pin))deny("independently retained v228 head required");
  const row=this.db.prepare("SELECT revision,checkpoint_hash FROM v230_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:row?.revision??0,
   hash:row?.checkpoint_hash??genesis(this.registerId,v228Pin.hash)});
 }
 _verified(v229Pin,v228Pin,publicationTrust,anchors){
  this.succession.audit(v229Pin,v228Pin,publicationTrust,anchors);
  const state=this.succession.state();
  if(state.head.generation<1)deny("no authenticated rotated reconciliation witness generation");
  this.succession._attestations(state);
  return state;
 }
 _generation(state,generation){
  if(!Number.isSafeInteger(generation)||generation<1||generation>state.head.generation)
   deny("unrecognized historical reconciliation witness generation");
  const transition=this.db.prepare(
   "SELECT transition_hash FROM v229_transitions WHERE generation=?").get(generation);
  const attestation=this.db.prepare(
   "SELECT attestation_hash FROM v229_attestations WHERE generation=?").get(generation);
  if(!transition||!attestation)
   deny("missing historically signed reconciliation generation");
  return {trust:state.rosters[generation],
   transition:transition.transition_hash,attestation:attestation.attestation_hash};
 }
 _evidence(publicationTrust,anchors){
  const snapshot=this.checkpoints._snapshot(publicationTrust,anchors);
  const conflict=snapshot.current.conflictHash===null?NO_CONFLICT:snapshot.current.conflictHash;
  if(snapshot.current.sequence===0&&conflict===NO_CONFLICT)
   deny("no recovered signed reconciliation evidence to checkpoint");
  return {reconciliationSequence:snapshot.current.sequence,
   reconciliationHash:snapshot.current.hash,conflictHash:conflict,
   publicationSequence:snapshot.publication.sequence,
   publicationHash:snapshot.publication.hash};
 }
 candidate(externalPrevious,v229Pin,v228Pin,publicationTrust,anchors){
  const state=this._verified(v229Pin,v228Pin,publicationTrust,anchors);
  const current=this.head(v228Pin);
  if(!obj(externalPrevious)||externalPrevious.revision!==current.revision||
     externalPrevious.hash!==current.hash)
   deny("externally pinned v230 predecessor mismatch");
  const generation=current.revision+1;
  if(generation>state.head.generation)
   deny("next authenticated generation required for new checkpoint");
  if(generation!==state.head.generation)
   deny("retired generation cannot issue checkpoints retroactively");
  const signer=this._generation(state,generation);
  this.checkpoints._separation(signer.trust,publicationTrust,anchors);
  const evidence=this._evidence(publicationTrust,anchors);
  const prior=this.db.prepare("SELECT checkpoint_json FROM v230_checkpoints ORDER BY revision DESC LIMIT 1").get();
  if(prior){
   const old=JSON.parse(prior.checkpoint_json);
   if(old.reconciliationHash===evidence.reconciliationHash&&
      old.conflictHash===evidence.conflictHash&&
      old.publicationHash===evidence.publicationHash)
    deny("repeated checkpoint for unchanged reconciliation state");
  }
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   revision:generation,predecessor:current.hash,generation,
   transitionHash:signer.transition,attestationHash:signer.attestation,
   signerRoster:rosterDigest(signer.trust),
   v228Revision:v228Pin.revision,v228Hash:v228Pin.hash,
   ...evidence,authorization:"DENY"});
 }
 append(cp,signatures,externalPrevious,v229Pin,v228Pin,publicationTrust,anchors){
  const state=this._verified(v229Pin,v228Pin,publicationTrust,anchors);
  const signer=this._generation(state,cp.generation);
  if(cp.signerRoster!==rosterDigest(signer.trust))
   deny("wrong historical signer roster for epoch checkpoint");
  // Reuse Ed25519 quorum verifier without changing the existing v228 writer.
  const wrapper={domain:"PALACO-INDUSTRIE/v228/independent-reconciliation-checkpoint/1",
   registerId:cp.registerId,revision:cp.revision,predecessor:cp.predecessor,
   reconciliationSequence:cp.reconciliationSequence,
   reconciliationHash:cp.reconciliationHash,conflictHash:cp.conflictHash,
   publicationSequence:cp.publicationSequence,publicationHash:cp.publicationHash,
   recoveryRevision:cp.v228Revision,recoveryCheckpointHash:cp.v228Hash,
   signerRoster:cp.signerRoster,authorization:"DENY"};
  // Epoch-specific signatures must cover v230 bytes, including the authenticated
  // generation and attestations, rather than the old v228 message.
  const {keys}=require("./v216-witness-succession");
  const {verify}=require("node:crypto");
  const roster=keys(signer.trust),message=bytes(cp);
  if(!Array.isArray(signatures)||signatures.length<2||signatures.length>roster.size)
   deny("two separate epoch reconciliation signatures required");
  const seen=new Set();
  for(const s of signatures){
   if(!obj(s)||!roster.has(s.witnessId)||seen.has(s.witnessId))
    deny("duplicate or untrusted epoch reconciliation signer");
   seen.add(s.witnessId);
   if(typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))
    deny("malformed epoch reconciliation signature");
   const raw=Buffer.from(s.signature,"base64");
   if(raw.length!==64||raw.toString("base64")!==s.signature||
     !verify(null,message,roster.get(s.witnessId).key,raw))
    deny("invalid epoch reconciliation signature");
  }
  const expected=this.candidate(externalPrevious,v229Pin,v228Pin,publicationTrust,anchors);
  if(JSON.stringify(expected)!==JSON.stringify(cp))
   deny("stale epoch reconciliation checkpoint candidate");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.head(v228Pin),evidence=this._evidence(publicationTrust,anchors);
   if(fresh.revision!==externalPrevious.revision||fresh.hash!==externalPrevious.hash||
      this.succession.state().head.hash!==v229Pin.hash||
      this.checkpoints.head().hash!==v228Pin.hash||
      evidence.reconciliationHash!==cp.reconciliationHash||
      evidence.conflictHash!==cp.conflictHash||
      evidence.publicationHash!==cp.publicationHash)
    deny("concurrent epoch reconciliation checkpoint history changed");
   const hash=sha(bytes(cp));
   this.db.prepare("INSERT INTO v230_checkpoints VALUES(?,?,?,?,?)").run(
    cp.revision,cp.generation,JSON.stringify(cp),JSON.stringify(signatures),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"ROTATED_EPOCH_RECONCILIATION_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,generation:cp.generation,witnesses:seen.size,
    hash,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalHead,v229Pin,v228Pin,publicationTrust,anchors){
  const state=this._verified(v229Pin,v228Pin,publicationTrust,anchors);
  const evidence=this._evidence(publicationTrust,anchors);
  const rows=this.db.prepare("SELECT * FROM v230_checkpoints ORDER BY revision").all();
  let predecessor=genesis(this.registerId,v228Pin.hash),prevRec=0,prevPub=0,prevConflict=NO_CONFLICT;
  let previousState=null;
  for(let i=0;i<rows.length;i++){
   const row=rows[i],cp=JSON.parse(row.checkpoint_json);
   const signer=this._generation(state,cp.generation);
   if(row.revision!==i+1||row.generation!==i+1||
      cp.revision!==row.revision||cp.generation!==row.generation||
      cp.registerId!==this.registerId||cp.predecessor!==predecessor||
      cp.transitionHash!==signer.transition||
      cp.attestationHash!==signer.attestation||
      cp.signerRoster!==rosterDigest(signer.trust)||
      cp.v228Revision!==v228Pin.revision||cp.v228Hash!==v228Pin.hash||
      cp.reconciliationSequence<prevRec||
      cp.publicationSequence<prevPub||
      cp.reconciliationSequence>evidence.reconciliationSequence||
      cp.publicationSequence>evidence.publicationSequence||
      cp.reconciliationHash!==this.checkpoints._recoveryAt(cp.reconciliationSequence)||
      cp.publicationHash!==this.checkpoints._publicationAt(
       cp.publicationSequence,publicationTrust,anchors)||
      row.checkpoint_hash!==sha(bytes(cp)))
    deny("historical epoch reconciliation lineage altered");
   if(prevConflict!==NO_CONFLICT&&cp.conflictHash!==prevConflict)
    deny("signed conflict continuity violated across generations");
   if(cp.conflictHash!==NO_CONFLICT&&cp.conflictHash!==evidence.conflictHash)
    deny("historical epoch signed conflict is missing");
   if(previousState&&previousState.reconciliationHash===cp.reconciliationHash&&
      previousState.publicationHash===cp.publicationHash&&
      previousState.conflictHash===cp.conflictHash)
    deny("duplicate historical epoch checkpoint without new evidence");
   this.checkpoints._separation(signer.trust,publicationTrust,anchors);
   this._verifyEpochSignatures(cp,JSON.parse(row.signatures_json),signer.trust);
   predecessor=row.checkpoint_hash;prevRec=cp.reconciliationSequence;
   prevPub=cp.publicationSequence;prevConflict=cp.conflictHash;previousState=cp;
  }
  if(!obj(externalHead)||externalHead.revision!==rows.length||
     externalHead.hash!==predecessor)
   deny("externally pinned epoch reconciliation checkpoint rollback");
  if(rows.length&&(previousState.reconciliationHash!==evidence.reconciliationHash||
      previousState.publicationHash!==evidence.publicationHash||
      previousState.conflictHash!==evidence.conflictHash))
   deny("latest epoch checkpoint does not cover recovered evidence");
  return Object.freeze({verdict:"HISTORICAL_EPOCH_RECONCILIATION_CHECKPOINTS_VERIFIED_ONLY",
   checkpoints:rows.length,authorization:"DENY"});
 }
 _verifyEpochSignatures(cp,signatures,trust){
  const {keys}=require("./v216-witness-succession");
  const {verify}=require("node:crypto");
  const roster=keys(trust);
  if(!Array.isArray(signatures)||signatures.length<2||signatures.length>roster.size)
   deny("two separate epoch reconciliation signatures required");
  const seen=new Set(),message=bytes(cp);
  for(const s of signatures){
   if(!obj(s)||!roster.has(s.witnessId)||seen.has(s.witnessId))
    deny("duplicate or untrusted epoch reconciliation signer");
   seen.add(s.witnessId);
   if(typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))
    deny("malformed epoch reconciliation signature");
   const raw=Buffer.from(s.signature,"base64");
   if(raw.length!==64||raw.toString("base64")!==s.signature||
      !verify(null,message,roster.get(s.witnessId).key,raw))
    deny("invalid epoch reconciliation signature");
  }
  return seen.size;
 }
}
module.exports={DOMAIN,genesis,bytes,EpochReconciliationCheckpoints};
