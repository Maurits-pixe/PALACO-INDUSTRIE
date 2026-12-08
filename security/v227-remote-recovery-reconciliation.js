"use strict";
// v227: offline recovery of burned v226 challenges; no automatic network retry.
// Signed evidence is verified locally, but does not prove external disk custody.
const {createHash}=require("node:crypto");
const {RemoteRecoveryRetriever,verifyResponse}=require("./v226-remote-recovery-retrieval");
const {verifyReceipt,eventHash:publicationEventHash}=require("./v225-recovery-checkpoint-publications");
const DOMAIN="PALACO-INDUSTRIE/v227/recovery-receipt-reconciliation/1";
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid recovery challenge");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId){return sha(enc([DOMAIN,"GENESIS",registerId]));}
function link(registerId,sequence,prior,challenge,outcome,packet,proof,signature,eventHash){
 return sha(enc([DOMAIN,"RECOVERY",registerId,sequence,prior,challenge,outcome,
  sha(enc(packet)),sha(enc(proof)),signature,eventHash]));
}
class DurableRemoteRecoveryReconciliation{
 constructor(retriever){
  if(!(retriever instanceof RemoteRecoveryRetriever))
   deny("authenticated v226 remote recovery retriever required");
  this.retriever=retriever;this.registry=retriever.registry;
  this.db=retriever.db;this.registerId=retriever.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v227_reconciliations(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   challenge TEXT UNIQUE NOT NULL,publication_id TEXT NOT NULL,
   witness_id TEXT NOT NULL,outcome TEXT NOT NULL
    CHECK(outcome IN ('VERIFIED','QUARANTINED')),
   packet_json TEXT NOT NULL,proof_json TEXT NOT NULL,
   proof_signature TEXT NOT NULL,event_hash TEXT NOT NULL,
   previous_hash TEXT NOT NULL,reconciliation_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v227_quarantine(
   singleton INTEGER PRIMARY KEY CHECK(singleton=1),
   reason TEXT NOT NULL,challenge TEXT NOT NULL,
   original_event_hash TEXT NOT NULL,original_packet_json TEXT NOT NULL,
   conflicting_packet_json TEXT NOT NULL,
   conflicting_proof_json TEXT NOT NULL,conflicting_signature TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS v227_conflicts(
   singleton INTEGER PRIMARY KEY CHECK(singleton=1),
   conflict_hash TEXT NOT NULL,challenge TEXT NOT NULL
  );`);
 }
 head(){
  const last=this.db.prepare(
   "SELECT sequence,reconciliation_hash FROM v227_reconciliations ORDER BY sequence DESC LIMIT 1").get();
  const conflict=this.db.prepare("SELECT conflict_hash FROM v227_conflicts WHERE singleton=1").get();
  return Object.freeze({sequence:last?.sequence??0,hash:last?.reconciliation_hash??
   genesis(this.registerId),conflictHash:conflict?.conflict_hash??null});
 }
 status(challenge){
  const row=this.db.prepare("SELECT outcome FROM v226_retrievals WHERE challenge=?").get(hex(challenge));
  if(!row)deny("unrecognized burned v226 challenge");
  const quarantine=this.db.prepare("SELECT 1 FROM v227_quarantine WHERE singleton=1").get();
  return Object.freeze({verdict:quarantine?"SIGNED_REMOTE_RECOVERY_CONFLICT_QUARANTINED":
   row.outcome==="UNCERTAIN"?"AWAITING_SIGNED_OFFLINE_READBACK_EVIDENCE":
   "EXISTING_SIGNED_READBACK_RETAINED",authorization:"DENY"});
 }
 _verifyChain(trust,anchors){
  this.retriever._pins(anchors);
  this.registry._sourceSeparation(trust,anchors.receiptTrust);
  this.registry._chain(anchors.v224,anchors.v223,anchors.v222,
   anchors.receiptTrust,anchors.pins);
  const local=this.registry.head(anchors.v222);
  if(local.sequence!==anchors.v225.sequence||local.hash!==anchors.v225.hash)
   deny("externally pinned v225 history mismatch");
 }
 _historical(publicationId,trust){
  const rows=this.db.prepare("SELECT * FROM v225_events ORDER BY sequence").all();
  const matches=[];
  for(const row of rows){
   const packet=JSON.parse(row.packet_json);
   if(packet?.receipt?.publicationId===publicationId){
    verifyReceipt(packet,trust);
    matches.push({row,packet});
   }
  }
  if(matches.length>1)deny("ambiguous independently signed publication history");
  return matches[0]??null;
 }
 reconcile(challenge,reply,trust,anchors){
  hex(challenge);
  if(!obj(reply))deny("offline recovery requires complete signed readback evidence");
  this._verifyChain(trust,anchors);
  if(this.db.prepare("SELECT 1 FROM v227_quarantine WHERE singleton=1").get()||
     this.db.prepare("SELECT 1 FROM v225_quarantine WHERE singleton=1").get())
   deny("permanent signed remote recovery quarantine persists");
  const pending=this.db.prepare("SELECT * FROM v226_retrievals WHERE challenge=?").get(challenge);
  if(!pending)deny("no reserved v226 readback challenge");
  if(pending.outcome!=="UNCERTAIN")deny("completed v226 readback cannot be recovered twice");
  if(this.db.prepare("SELECT 1 FROM v227_reconciliations WHERE challenge=?").get(challenge))
   deny("reconciliation already consumed");
  const verified=verifyResponse(reply,trust,pending.witness_id,
   pending.publication_id,challenge);
  if(verified.receipt.registerId!==this.registerId)
   deny("signed recovery register mismatch");
  const local=this.registry._checkpoint(verified.receipt.checkpointRevision);
  if(!local)deny("unknown v224 recovery checkpoint");
  const old=this._historical(pending.publication_id,trust);
  const same=old&&old.row.packet_json===JSON.stringify(reply.packet);
  if(old&&!same){
   // Distinct valid signed packets for the same publication ID are not
   // adjudicated: preserve both and quarantine. No network or v225 mutation.
   const expected=publicationEventHash(this.registerId,old.row.sequence,
    old.row.previous_hash,old.row.event_type,old.packet);
   if(expected!==old.row.event_hash)
    deny("historical signed publication hash changed");
   this.db.exec("BEGIN IMMEDIATE");
   try{
    if(this.db.prepare("SELECT 1 FROM v227_quarantine WHERE singleton=1").get())
     deny("signed recovery quarantine already exists");
    this.db.prepare("INSERT INTO v227_quarantine VALUES(1,?,?,?,?,?,?,?)").run(
     "SIGNED_READBACK_PACKET_SPLIT_VIEW",challenge,old.row.event_hash,
     old.row.packet_json,JSON.stringify(reply.packet),
     JSON.stringify(reply.proof),reply.signature);
    const conflictHash=sha(enc([DOMAIN,"SIGNED_CONFLICT",this.registerId,
     challenge,old.row.event_hash,old.row.packet_json,JSON.stringify(reply.packet),
     JSON.stringify(reply.proof),reply.signature]));
    this.db.prepare("INSERT INTO v227_conflicts VALUES(1,?,?)").run(conflictHash,challenge);
    this.db.exec("COMMIT");
   }catch(e){this.db.exec("ROLLBACK");throw e;}
   return Object.freeze({verdict:"SIGNED_REMOTE_READBACK_SPLIT_VIEW_QUARANTINED",
    authorization:"DENY"});
  }
  let eventHash;
  if(same){
   if(old.row.event_hash!==publicationEventHash(this.registerId,
      old.row.sequence,old.row.previous_hash,old.row.event_type,old.packet))
    deny("historical signed receipt event changed");
   if(old.row.event_type!=="RECEIPT"&&old.row.event_type!=="CONFLICT")
    deny("unrecognized signed receipt event");
   eventHash=old.row.event_hash;
  }else{
   const stored=this.registry.receive(reply.packet,trust,anchors.v225,
    anchors.v224,anchors.v223,anchors.v222,anchors.receiptTrust,anchors.pins);
   eventHash=stored.hash;
  }
  const event=this.db.prepare("SELECT * FROM v225_events WHERE event_hash=?").get(eventHash);
  if(!event||event.packet_json!==JSON.stringify(reply.packet)||
      !["RECEIPT","CONFLICT"].includes(event.event_type))
   deny("signed recovery evidence missing durable v225 event");
  const outcome=event.event_type==="CONFLICT"?"QUARANTINED":"VERIFIED";
  const previous=this.head(),sequence=previous.sequence+1;
  const digest=link(this.registerId,sequence,previous.hash,challenge,outcome,
   reply.packet,reply.proof,reply.signature,eventHash);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT outcome FROM v226_retrievals WHERE challenge=?")
      .get(challenge)?.outcome!=="UNCERTAIN")
    deny("readback changed before local reconciliation commit");
   this.db.prepare("INSERT INTO v227_reconciliations VALUES(?,?,?,?,?,?,?,?,?,?,?)").run(
    sequence,challenge,pending.publication_id,pending.witness_id,outcome,
    JSON.stringify(reply.packet),JSON.stringify(reply.proof),reply.signature,
    eventHash,previous.hash,digest);
   this.db.prepare(`UPDATE v226_retrievals SET outcome=?,packet_json=?,
    proof_json=?,proof_signature=?,result_event_hash=?
    WHERE challenge=? AND outcome='UNCERTAIN'`).run(
     outcome,JSON.stringify(reply.packet),JSON.stringify(reply.proof),
     reply.signature,eventHash,challenge);
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  return Object.freeze({verdict:"SIGNED_OFFLINE_REMOTE_READBACK_RECONCILED_ONLY",
   outcome,reconciliationHash:digest,authorization:"DENY"});
 }
 audit(externalHead,trust,anchors){
  this._verifyChain(trust,anchors);
  const rows=this.db.prepare("SELECT * FROM v227_reconciliations ORDER BY sequence").all();
  let predecessor=genesis(this.registerId);
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json),proof=JSON.parse(row.proof_json);
   const journal=this.db.prepare("SELECT * FROM v226_retrievals WHERE challenge=?")
    .get(row.challenge);
   if(!journal||row.sequence!==i+1||row.previous_hash!==predecessor||
      row.publication_id!==journal.publication_id||
      row.witness_id!==journal.witness_id||row.outcome!==journal.outcome)
    deny("signed recovery archive sequence or source changed");
   verifyResponse({packet,proof,signature:row.proof_signature},trust,
    row.witness_id,row.publication_id,row.challenge);
   const event=this.db.prepare("SELECT * FROM v225_events WHERE event_hash=?")
    .get(row.event_hash);
   if(!event||event.packet_json!==row.packet_json||
      event.event_type!==(row.outcome==="QUARANTINED"?"CONFLICT":"RECEIPT")||
      journal.result_event_hash!==row.event_hash||
      journal.packet_json!==row.packet_json||
      journal.proof_json!==row.proof_json||
      journal.proof_signature!==row.proof_signature)
    deny("historical recovered readback and publication event diverged");
   const digest=link(this.registerId,row.sequence,predecessor,row.challenge,row.outcome,
    packet,proof,row.proof_signature,row.event_hash);
   if(digest!==row.reconciliation_hash)
    deny("historical signed reconciliation hash altered");
   predecessor=digest;
  }
  const conflict=this.db.prepare("SELECT * FROM v227_conflicts WHERE singleton=1").get();
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     externalHead.hash!==predecessor||
     externalHead.conflictHash!==(conflict?.conflict_hash??null))
   deny("externally pinned remote recovery reconciliation rollback");
  const q=this.db.prepare("SELECT * FROM v227_quarantine WHERE singleton=1").get();
  if(Boolean(conflict)!==Boolean(q))
   deny("signed recovery quarantine removed or conflict marker altered");
  if(q){
   const expectedConflict=sha(enc([DOMAIN,"SIGNED_CONFLICT",this.registerId,
    q.challenge,q.original_event_hash,q.original_packet_json,
    q.conflicting_packet_json,q.conflicting_proof_json,q.conflicting_signature]));
   if(q.reason!=="SIGNED_READBACK_PACKET_SPLIT_VIEW"||
      q.original_packet_json===q.conflicting_packet_json||
      conflict.challenge!==q.challenge||conflict.conflict_hash!==expectedConflict)
    deny("signed readback split-view quarantine altered");
   const journal=this.db.prepare("SELECT * FROM v226_retrievals WHERE challenge=?")
    .get(q.challenge);
   const original=JSON.parse(q.original_packet_json),
    conflicting=JSON.parse(q.conflicting_packet_json);
   verifyReceipt(original,trust);
   if(!journal)deny("missing burned recovery readback for signed conflict");
   verifyResponse({packet:conflicting,proof:JSON.parse(q.conflicting_proof_json),
    signature:q.conflicting_signature},trust,
    journal.witness_id,journal.publication_id,q.challenge);
   const event=this.db.prepare("SELECT * FROM v225_events WHERE event_hash=?")
    .get(q.original_event_hash);
   if(!event||event.packet_json!==q.original_packet_json||
      event.event_hash!==publicationEventHash(this.registerId,event.sequence,
       event.previous_hash,event.event_type,original))
    deny("historical signed conflict source event lost");
   return Object.freeze({verdict:"SIGNED_REMOTE_READBACK_CONFLICT_QUARANTINED",
    reconciliations:rows.length,authorization:"DENY"});
  }
  return Object.freeze({verdict:"SIGNED_REMOTE_READBACK_RECONCILIATION_VERIFIED_ONLY",
   reconciliations:rows.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,link,DurableRemoteRecoveryReconciliation};
