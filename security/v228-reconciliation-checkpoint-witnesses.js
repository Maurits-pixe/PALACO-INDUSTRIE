"use strict";
// v228: signed checkpoints of the locally audited v227 reconciliation chain.
// Signatures attest evidence continuity, not off-host storage or authority.
const {createHash,verify}=require("node:crypto");
const {keys}=require("./v216-witness-succession");
const {DurableRemoteRecoveryReconciliation,genesis:recoveryGenesis}=
 require("./v227-remote-recovery-reconciliation");
const DOMAIN="PALACO-INDUSTRIE/v228/independent-reconciliation-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid SHA-256 anchor");return v;}
function count(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid sequence");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
const NO_CONFLICT=sha(enc([DOMAIN,"NO_SIGNED_CONFLICT"]));
function conflictHash(v){return v===null?NO_CONFLICT:hex(v);}
function genesis(registerId){return sha(enc([DOMAIN,"GENESIS",id(registerId)]));}
function rosterDigest(trust){
 const entries=[...keys(trust)].map(([name,value])=>[name,value.fp])
  .sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(enc([DOMAIN,"CHECKPOINT_SIGNER_ROSTER",entries]));
}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("incorrect recovery reconciliation checkpoint domain");
 return enc([DOMAIN,"RECONCILIATION_CHECKPOINT",id(cp.registerId),
  count(cp.revision),hex(cp.predecessor),count(cp.reconciliationSequence),
  hex(cp.reconciliationHash),hex(cp.conflictHash),count(cp.publicationSequence),
  hex(cp.publicationHash),count(cp.recoveryRevision),hex(cp.recoveryCheckpointHash),
  hex(cp.signerRoster),"DENY"]);
}
function verifyQuorum(cp,signatures,trust){
 const roster=keys(trust);
 if(cp.signerRoster!==rosterDigest(trust))deny("reconciliation checkpoint signer roster mismatch");
 if(!Array.isArray(signatures)||signatures.length<2||signatures.length>roster.size)
  deny("two separate reconciliation checkpoint signatures required");
 const seen=new Set(),msg=bytes(cp);
 for(const signature of signatures){
  if(!obj(signature)||!roster.has(signature.witnessId)||seen.has(signature.witnessId))
   deny("untrusted or duplicate reconciliation checkpoint witness");
  seen.add(signature.witnessId);
  if(typeof signature.signature!=="string"||
     !/^[A-Za-z0-9+/]{86}==$/.test(signature.signature))
   deny("invalid reconciliation checkpoint signature encoding");
  const raw=Buffer.from(signature.signature,"base64");
  if(raw.length!==64||raw.toString("base64")!==signature.signature||
     !verify(null,msg,roster.get(signature.witnessId).key,raw))
   deny("reconciliation checkpoint Ed25519 signature mismatch");
 }
 return seen.size;
}
class IndependentReconciliationCheckpoints{
 constructor(recovery){
  if(!(recovery instanceof DurableRemoteRecoveryReconciliation))
   deny("v227 authenticated reconciliation evidence required");
  this.recovery=recovery;this.db=recovery.db;this.registerId=recovery.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v228_checkpoints(
   revision INTEGER PRIMARY KEY CHECK(revision>0),
   checkpoint_json TEXT NOT NULL,signatures_json TEXT NOT NULL,
   checkpoint_hash TEXT NOT NULL UNIQUE
  );`);
 }
 head(){
  const last=this.db.prepare("SELECT revision,checkpoint_hash FROM v228_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:last?.revision??0,hash:last?.checkpoint_hash??
   genesis(this.registerId)});
 }
 _separation(trust,publicationTrust,anchors){
  // The v225 source separation rejects reuse of v219/v216/v217/v222/v223
  // keys. The explicit test additionally rules out v225 publication keys.
  this.recovery.registry._sourceSeparation(trust,anchors.receiptTrust);
  const disallowed=new Set([...keys(publicationTrust).values()].map(x=>x.fp));
  for(const entry of keys(trust).values()){
   if(disallowed.has(entry.fp))
    deny("reconciliation checkpoint witness reuses v225 publication receipt signing key");
  }
 }
 _snapshot(publicationTrust,anchors){
  this.recovery.audit(this.recovery.head(),publicationTrust,anchors);
  const current=this.recovery.head();
  const pub=this.recovery.registry.head(anchors.v222);
  if(pub.sequence!==anchors.v225.sequence||pub.hash!==anchors.v225.hash)
   deny("historical recovery publication head mismatch");
  return {current,publication:pub};
 }
 candidate(externalPrevious,checkpointTrust,publicationTrust,anchors){
  this._separation(checkpointTrust,publicationTrust,anchors);
  const snapshot=this._snapshot(publicationTrust,anchors),previous=this.head();
  if(!obj(externalPrevious)||externalPrevious.revision!==previous.revision||
     externalPrevious.hash!==previous.hash)
   deny("externally pinned reconciliation checkpoint predecessor mismatch");
  if(snapshot.current.sequence===0&&snapshot.current.conflictHash===null)
   deny("no recovered signed remote evidence to checkpoint");
  const prior=this.db.prepare("SELECT checkpoint_json FROM v228_checkpoints ORDER BY revision DESC LIMIT 1").get();
  if(prior){
   const old=JSON.parse(prior.checkpoint_json);
   if(old.reconciliationHash===snapshot.current.hash&&
      old.reconciliationSequence===snapshot.current.sequence&&
      old.conflictHash===conflictHash(snapshot.current.conflictHash)&&
      old.publicationHash===snapshot.publication.hash)
    deny("no new signed reconciliation evidence since last checkpoint");
  }
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   revision:previous.revision+1,predecessor:previous.hash,
   reconciliationSequence:snapshot.current.sequence,
   reconciliationHash:snapshot.current.hash,
   conflictHash:conflictHash(snapshot.current.conflictHash),
   publicationSequence:snapshot.publication.sequence,
   publicationHash:snapshot.publication.hash,
   recoveryRevision:anchors.v224.revision,
   recoveryCheckpointHash:anchors.v224.hash,
   signerRoster:rosterDigest(checkpointTrust),authorization:"DENY"});
 }
 append(cp,signatures,externalPrevious,checkpointTrust,publicationTrust,anchors){
  this._separation(checkpointTrust,publicationTrust,anchors);
  const quorum=verifyQuorum(cp,signatures,checkpointTrust);
  const expected=this.candidate(externalPrevious,checkpointTrust,publicationTrust,anchors);
  if(JSON.stringify(cp)!==JSON.stringify(expected))
   deny("stale signed reconciliation checkpoint candidate");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.head(),snapshot=this._snapshot(publicationTrust,anchors);
   if(fresh.revision!==externalPrevious.revision||fresh.hash!==externalPrevious.hash||
      snapshot.current.sequence!==cp.reconciliationSequence||
      snapshot.current.hash!==cp.reconciliationHash||
      conflictHash(snapshot.current.conflictHash)!==cp.conflictHash||
      snapshot.publication.hash!==cp.publicationHash)
    deny("concurrent recovery checkpoint evidence changed");
   const hash=sha(bytes(cp));
   this.db.prepare("INSERT INTO v228_checkpoints VALUES(?,?,?,?)").run(
    cp.revision,JSON.stringify(cp),JSON.stringify(signatures),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"TWO_WITNESS_RECONCILIATION_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,witnesses:quorum,hash,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 _recoveryAt(sequence){
  count(sequence);
  if(sequence===0)return recoveryGenesis(this.registerId);
  const row=this.db.prepare("SELECT reconciliation_hash FROM v227_reconciliations WHERE sequence=?")
   .get(sequence);
  if(!row)deny("missing historical signed reconciliation evidence");
  return row.reconciliation_hash;
 }
 _publicationAt(sequence,publicationTrust,anchors){
  count(sequence);
  const {genesis:receiptGenesis,verifyReceipt,eventHash}=
    require("./v225-recovery-checkpoint-publications");
  let previous=receiptGenesis(this.registerId,anchors.v222.hash);
  const rows=this.db.prepare("SELECT * FROM v225_events WHERE sequence<=? ORDER BY sequence").all(sequence);
  if(rows.length!==sequence)deny("missing signed historical publication events");
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json);
   verifyReceipt(packet,publicationTrust);
   if(row.sequence!==i+1||row.previous_hash!==previous||
      row.event_hash!==eventHash(this.registerId,row.sequence,previous,row.event_type,packet))
    deny("historic signed publication event chain changed");
   previous=row.event_hash;
  }
  return previous;
 }
 audit(externalHead,checkpointTrust,publicationTrust,anchors){
  this._separation(checkpointTrust,publicationTrust,anchors);
  const snapshot=this._snapshot(publicationTrust,anchors);
  const records=this.db.prepare("SELECT * FROM v228_checkpoints ORDER BY revision").all();
  let predecessor=genesis(this.registerId),lastRecovery=0,lastPublication=0;
  let previousConflict=NO_CONFLICT,prior=null;
  for(let i=0;i<records.length;i++){
   const row=records[i],cp=JSON.parse(row.checkpoint_json);
   if(row.revision!==i+1||cp.revision!==i+1||cp.registerId!==this.registerId||
      cp.predecessor!==predecessor||cp.recoveryRevision!==anchors.v224.revision||
      cp.recoveryCheckpointHash!==anchors.v224.hash||
      cp.reconciliationSequence<lastRecovery||
      cp.publicationSequence<lastPublication||
      cp.reconciliationSequence>snapshot.current.sequence||
      cp.publicationSequence>snapshot.publication.sequence||
      cp.reconciliationHash!==this._recoveryAt(cp.reconciliationSequence)||
      cp.publicationHash!==this._publicationAt(cp.publicationSequence,
       publicationTrust,anchors)||
      row.checkpoint_hash!==sha(bytes(cp)))
    deny("historical reconciliation checkpoint history altered");
   if(previousConflict!==NO_CONFLICT&&cp.conflictHash!==previousConflict)
    deny("signed reconciliation conflict checkpoint removed or changed");
   if(cp.conflictHash!==NO_CONFLICT&&
      cp.conflictHash!==conflictHash(snapshot.current.conflictHash))
    deny("historical signed reconciliation conflict evidence missing");
   if(prior&&prior.reconciliationHash===cp.reconciliationHash&&
      prior.publicationHash===cp.publicationHash&&
      prior.conflictHash===cp.conflictHash)
    deny("repeated unchanged reconciliation checkpoint");
   verifyQuorum(cp,JSON.parse(row.signatures_json),checkpointTrust);
   previousConflict=cp.conflictHash;
   lastRecovery=cp.reconciliationSequence;lastPublication=cp.publicationSequence;
   predecessor=row.checkpoint_hash;prior=cp;
  }
  if(!obj(externalHead)||externalHead.revision!==records.length||
     externalHead.hash!==predecessor)
   deny("externally pinned reconciliation checkpoint rollback");
  if(records.length&&
     (prior.reconciliationHash!==snapshot.current.hash||
      prior.reconciliationSequence!==snapshot.current.sequence||
      prior.publicationHash!==snapshot.publication.hash||
      prior.conflictHash!==conflictHash(snapshot.current.conflictHash)))
   deny("latest signed reconciliation checkpoint does not cover current evidence");
  return Object.freeze({verdict:"HISTORICAL_INDEPENDENT_RECONCILIATION_CHECKPOINTS_VERIFIED_ONLY",
   checkpoints:records.length,quarantined:snapshot.current.conflictHash!==null,
   authorization:"DENY"});
 }
}
module.exports={DOMAIN,NO_CONFLICT,genesis,bytes,rosterDigest,verifyQuorum,
 IndependentReconciliationCheckpoints};
