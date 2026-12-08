"use strict";
// PALACO INDUSTRIE v202 — local fail-closed publication barrier for v200 mutations.
// Every guarded operation leaves a durable quarantine marker until an externally
// signed v201 successor snapshot is verified. No live witness publisher is implied.
const {createHash}=require("node:crypto");
const {DurableNonceRegistry}=require("./v200-durable-recipient-nonce");
const {verifySnapshotHistory,auditLatestNonceSnapshot,linkedDigest}=require("./v201-nonce-snapshot-succession");
const DOMAIN="PALACO-INDUSTRIE/v202/mandatory-snapshot-reconciliation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function seq(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function object(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function hash(value){return createHash("sha256").update(JSON.stringify(value)).digest("hex");}
function eventId(operation,nonce,sequence,priorHead){
 if(operation!=="issue"&&operation!=="consume")deny("unsupported guarded operation");
 return hash([DOMAIN,"OPERATION",operation,id(nonce),seq(sequence),digest(priorHead)]);
}
function trustDigest(trust){
 if(!object(trust)||!Array.isArray(trust.witnesses))deny("missing witness trust");
 return hash([DOMAIN,"WITNESS_POLICY",trust]);
}
class MandatorySnapshotGate{
 constructor(registry,registerId){
  if(!(registry instanceof DurableNonceRegistry))deny("invalid v200 registry");
  this.registry=registry;this.registerId=id(registerId);
  this.db=registry.db;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v202_barrier(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    register_id TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN ('READY','PENDING')),
    sequence INTEGER NOT NULL CHECK(sequence>=1),
    anchor TEXT NOT NULL, snapshot TEXT NOT NULL,genesis_digest TEXT NOT NULL,
    trust_digest TEXT NOT NULL,
    pending_event TEXT, pending_op TEXT,pending_nonce TEXT,
    CHECK((status='READY' AND pending_event IS NULL AND pending_op IS NULL AND pending_nonce IS NULL)
       OR (status='PENDING' AND pending_event IS NOT NULL AND pending_op IS NOT NULL AND pending_nonce IS NOT NULL))
   );`);
 }
 state(){
  const r=this.db.prepare("SELECT * FROM v202_barrier WHERE singleton=1").get();
  if(!r)return null;
  if(r.register_id!==this.registerId)deny("barrier register identity mismatch");
  return Object.freeze({status:r.status,sequence:r.sequence,anchor:r.anchor,
   snapshot:r.snapshot,pendingEvent:r.pending_event,operation:r.pending_op,nonce:r.pending_nonce});
 }
 initialize(history,trust,pin){
  const evidence=auditLatestNonceSnapshot(this.registry,history,trust,pin);
  const verified=verifySnapshotHistory(history,trust,pin);
  if(verified.registerId!==this.registerId||verified.sequence<1)
    deny("unacceptable initial signed snapshot");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.state())deny("barrier already initialized");
   this.db.prepare("INSERT INTO v202_barrier VALUES(1,?,'READY',?,?,?,?,?,NULL,NULL,NULL)").run(
    this.registerId,verified.sequence,verified.digest,evidence.snapshot,
    pin.genesisDigest,trustDigest(trust));
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INITIAL_ATTESTED_BARRIER_ONLY",authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 checkReady(history,trust,pin){
  const r=this.state();
  if(!r||r.status!=="READY")deny("unresolved publication barrier");
  const v=verifySnapshotHistory(history,trust,pin);
  if(v.registerId!==this.registerId||v.sequence!==r.sequence||
     v.digest!==r.anchor||pin.genesisDigest!==this._genesis()||
     trustDigest(trust)!==this._trust())
    deny("signed baseline or trusted witness policy mismatch");
  if(v.latestSnapshot!==r.snapshot)deny("attested predecessor snapshot mismatch");
  this.registry.audit(r.snapshot);
  return r;
 }
 _genesis(){return this.db.prepare("SELECT genesis_digest FROM v202_barrier WHERE singleton=1").get()?.genesis_digest;}
 _trust(){return this.db.prepare("SELECT trust_digest FROM v202_barrier WHERE singleton=1").get()?.trust_digest;}
 run(operation,argumentsList,history,trust,pin){
  if(operation!=="issue"&&operation!=="consume"||
     !Array.isArray(argumentsList)||argumentsList.length!==5)
    deny("invalid guarded operation arguments");
  const expected=argumentsList[4];
  if(!object(expected))deny("missing expected recipient challenge");
  const nonce=id(expected.nonce);
  const previous=this.checkReady(history,trust,pin);
  const event=eventId(operation,nonce,previous.sequence+1,previous.anchor);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.state();
   if(!fresh||fresh.status!=="READY"||fresh.anchor!==previous.anchor||
      fresh.snapshot!==previous.snapshot||this.registry.snapshot()!==previous.snapshot)
     deny("concurrent or unverified predecessor mutation");
   const changes=this.db.prepare(`UPDATE v202_barrier SET status='PENDING',
      pending_event=?,pending_op=?,pending_nonce=? WHERE singleton=1 AND status='READY'
      AND anchor=? AND snapshot=?`).run(event,operation,nonce,previous.anchor,previous.snapshot);
   if(changes.changes!==1)deny("publication barrier CAS failed");
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  // v200 owns its own write transaction. Even on operation failure the prior
  // durable PENDING marker deliberately remains until signed reconciliation.
  const result=operation==="issue"
    ?this.registry.issue(argumentsList[0],argumentsList[1],argumentsList[2],argumentsList[4])
    :this.registry.consume(argumentsList[0],argumentsList[1],argumentsList[2],
       argumentsList[3],argumentsList[4]);
  return Object.freeze({verdict:"PENDING_INDEPENDENT_SNAPSHOT_ATTESTATION",
   eventId:event,nonce,localResult:result.verdict,authorization:"DENY"});
 }
 reconcile(history,trust,pin){
  const r=this.state();
  if(!r||r.status!=="PENDING")deny("no pending publication to reconcile");
  const verified=verifySnapshotHistory(history,trust,pin);
  if(trustDigest(trust)!==this._trust())
    deny("trusted witness policy mismatch");
  if(verified.registerId!==this.registerId||pin.genesisDigest!==this._genesis()||
     verified.sequence!==r.sequence+1)
    deny("snapshot succession not exactly one transition");
  const entry=history.entries.at(-1);
  if(!entry||entry.previous!==r.anchor||entry.eventId!==r.pendingEvent||
     entry.snapshot!==this.registry.snapshot())
    deny("signed publication does not bind pending operation and actual state");
  // Verifies the stored v200 receipts against the attested post-transition state.
  this.registry.audit(verified.latestSnapshot);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.state();
   if(!fresh||fresh.status!=="PENDING"||fresh.anchor!==r.anchor||
      fresh.pendingEvent!==r.pendingEvent||this.registry.snapshot()!==verified.latestSnapshot)
     deny("publication reconciliation concurrent modification");
   const updated=this.db.prepare(`UPDATE v202_barrier SET
      status='READY',sequence=?,anchor=?,snapshot=?,
      pending_event=NULL,pending_op=NULL,pending_nonce=NULL
      WHERE singleton=1 AND status='PENDING' AND anchor=? AND pending_event=?`)
      .run(verified.sequence,verified.digest,verified.latestSnapshot,r.anchor,r.pendingEvent);
   if(updated.changes!==1)deny("publication reconciliation CAS failed");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_PUBLICATION_RECONCILED_EVIDENCE_ONLY",
    sequence:verified.sequence,anchor:verified.digest,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
}
module.exports={DOMAIN,eventId,MandatorySnapshotGate};
