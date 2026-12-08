"use strict";
// v221: offline recovery of burned v220 readback attempts. No network retries.
// A signed offline witness reply is evidence, never automatic release authority.
const {createHash}=require("node:crypto");
const {RemoteEpochRetriever,verifyResponse}=require("./v220-remote-epoch-retrieval");
const {eventHash}=require("./v219-independent-epoch-publications");
const DOMAIN="PALACO-INDUSTRIE/v221/durable-readback-recovery/1";
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function encoded(x){return Buffer.from(JSON.stringify(x),"utf8");}
function validHash(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid recovery challenge");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function genesis(registerId){return sha(encoded([DOMAIN,"GENESIS",registerId]));}
function link(registerId,sequence,prior,challenge,outcome,packet,proof,signature,eventHashValue){
 return sha(encoded([DOMAIN,"RECOVERY",registerId,sequence,prior,challenge,outcome,
    sha(encoded(packet)),sha(encoded(proof)),signature,eventHashValue]));
}
class DurableReceiptRecovery{
 constructor(retriever){
  if(!(retriever instanceof RemoteEpochRetriever))deny("v220 retrieval registry required");
  this.retriever=retriever;this.registry=retriever.registry;
  this.db=retriever.db;this.registerId=this.registry.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v221_recoveries(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   challenge TEXT UNIQUE NOT NULL,publication_id TEXT NOT NULL,
   witness_id TEXT NOT NULL,outcome TEXT NOT NULL,
   packet_json TEXT NOT NULL,proof_json TEXT NOT NULL,
   signature TEXT NOT NULL,event_hash TEXT NOT NULL,
   previous_hash TEXT NOT NULL,recovery_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v221_quarantine(
   singleton INTEGER PRIMARY KEY CHECK(singleton=1),
   reason TEXT NOT NULL,challenge TEXT NOT NULL,
   local_packet_json TEXT NOT NULL,remote_packet_json TEXT NOT NULL,
   remote_proof_json TEXT NOT NULL,remote_signature TEXT NOT NULL
  );`);
 }
 head(){
  const last=this.db.prepare("SELECT sequence,recovery_hash FROM v221_recoveries ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({sequence:last?.sequence??0,hash:last?.recovery_hash??genesis(this.registerId)});
 }
 status(challenge){
  const row=this.db.prepare("SELECT * FROM v220_retrievals WHERE challenge=?").get(validHash(challenge));
  if(!row)deny("missing burned readback challenge");
  const q=this.db.prepare("SELECT 1 FROM v221_quarantine WHERE singleton=1").get();
  return Object.freeze({verdict:q?"DURABLE_RECOVERY_QUARANTINED":
    row.outcome==="UNCERTAIN"?"RECOVERY_REQUIRES_SIGNED_OFFLINE_EVIDENCE":
      "EXISTING_SIGNED_READBACK_RETAINED",authorization:"DENY"});
 }
 reconcile(challenge,reply,trust,pins){
  validHash(challenge);
  if(!obj(reply))deny("offline recovery requires signed reply");
  const journal=this.db.prepare("SELECT * FROM v220_retrievals WHERE challenge=?").get(challenge);
  if(!journal)deny("no reserved retrieval for recovery");
  if(this.db.prepare("SELECT 1 FROM v221_quarantine WHERE singleton=1").get()||
     this.registry.state(pins).status==="QUARANTINED")
   deny("recovery quarantine persists");
  if(journal.outcome!=="UNCERTAIN")deny("completed retrieval cannot be recovered twice");
  if(this.db.prepare("SELECT 1 FROM v221_recoveries WHERE challenge=?").get(challenge))
   deny("recovery challenge already consumed");
  const verified=verifyResponse(reply,trust,journal.witness_id,journal.publication_id,challenge);
  this.registry._verifyChain(pins);this.registry._independentWitnesses(trust,pins);
  const local=this.registry._local(verified.receipt.revision);
  if(!local||verified.receipt.registerId!==this.registerId)
   deny("offline evidence references unknown epoch checkpoint");
  // The v219 signed journal may have been committed immediately before a crash.
  const prior=this.db.prepare("SELECT * FROM v219_events WHERE packet_json LIKE ? ORDER BY sequence").all("%");
  const priorPackets=prior.filter(row=>{
   try{
    const p=JSON.parse(row.packet_json);
    return p.receipt?.publicationId===journal.publication_id;
   }catch{return false;}
  });
  if(priorPackets.length>1)deny("ambiguous historical publication evidence");
  const old=priorPackets[0],matching=old&&old.packet_json===JSON.stringify(reply.packet);
  const conflicting=Boolean(old&&!matching);
  let resultHash;
  if(conflicting){
   const oldProof=JSON.parse(old.packet_json);
   // Both v219 historical packet and newly supplied reply have valid signed witnesses.
   // Verify historical signature before recording independently signed contradiction.
   const {verifyReceipt}=require("./v219-independent-epoch-publications");
   verifyReceipt(oldProof,trust);
   this.db.exec("BEGIN IMMEDIATE");
   try{
    this.db.prepare("INSERT INTO v221_quarantine VALUES(1,?,?,?,?,?,?)").run(
     "SIGNED_RECOVERY_PACKET_SPLIT_VIEW",challenge,old.packet_json,
     JSON.stringify(reply.packet),JSON.stringify(reply.proof),reply.signature);
    this.db.exec("COMMIT");
   }catch(e){this.db.exec("ROLLBACK");throw e;}
   return Object.freeze({verdict:"SIGNED_RECOVERY_PACKET_SPLIT_VIEW_QUARANTINED",
     authorization:"DENY"});
  }
  if(matching){
   const actual=eventHash(this.registerId,old.sequence,old.previous_hash,old.kind,
    JSON.parse(old.packet_json));
   if(actual!==old.event_hash)deny("historical signed publication event changed");
   resultHash=old.event_hash;
  }else{
   // This is local evidence ingestion, not another remote request.
   const accepted=this.registry.receive(reply.packet,trust,pins);
   resultHash=accepted.eventHash;
  }
  const kind=this.db.prepare("SELECT kind FROM v219_events WHERE event_hash=?").get(resultHash)?.kind;
  if(!["RECEIPT","CONFLICT"].includes(kind))deny("missing accepted local evidence event");
  const outcome=kind==="CONFLICT"?"QUARANTINED":"VERIFIED";
  const oldHead=this.head(),sequence=oldHead.sequence+1;
  const digest=link(this.registerId,sequence,oldHead.hash,challenge,outcome,
    reply.packet,reply.proof,reply.signature,resultHash);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const current=this.db.prepare("SELECT outcome FROM v220_retrievals WHERE challenge=?").get(challenge);
   if(current?.outcome!=="UNCERTAIN")deny("recovery journal changed");
   this.db.prepare("INSERT INTO v221_recoveries VALUES(?,?,?,?,?,?,?,?,?,?,?)")
    .run(sequence,challenge,journal.publication_id,journal.witness_id,outcome,
     JSON.stringify(reply.packet),JSON.stringify(reply.proof),reply.signature,
     resultHash,oldHead.hash,digest);
   this.db.prepare(`UPDATE v220_retrievals
    SET outcome=?,packet_json=?,proof_json=?,proof_signature=?,result_event_hash=?
    WHERE challenge=? AND outcome='UNCERTAIN'`)
    .run(outcome,JSON.stringify(reply.packet),JSON.stringify(reply.proof),
      reply.signature,resultHash,challenge);
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  return Object.freeze({verdict:"SIGNED_OFFLINE_RECOVERY_EVIDENCE_ARCHIVED_ONLY",
   outcome,recoveryHash:digest,authorization:"DENY"});
 }
 audit(externalHead,trust,pins){
  this.registry._verifyChain(pins);this.registry._independentWitnesses(trust,pins);
  const rows=this.db.prepare("SELECT * FROM v221_recoveries ORDER BY sequence").all();
  let predecessor=genesis(this.registerId);
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json),proof=JSON.parse(row.proof_json);
   const journal=this.db.prepare("SELECT * FROM v220_retrievals WHERE challenge=?")
    .get(row.challenge);
   if(!journal||row.sequence!==i+1||row.previous_hash!==predecessor||
      row.publication_id!==journal.publication_id||
      row.witness_id!==journal.witness_id||row.outcome!==journal.outcome)
    deny("recovery journal sequence or source binding changed");
   verifyResponse({packet,proof,signature:row.signature},trust,row.witness_id,
      row.publication_id,row.challenge);
   const event=this.db.prepare("SELECT * FROM v219_events WHERE event_hash=?")
    .get(row.event_hash);
   if(!event||event.packet_json!==row.packet_json||
      event.kind!==(row.outcome==="QUARANTINED"?"CONFLICT":"RECEIPT")||
      journal.result_event_hash!==row.event_hash||
      journal.packet_json!==row.packet_json||
      journal.proof_json!==row.proof_json||
      journal.proof_signature!==row.signature)
    deny("recovery and signed receipt event diverged");
   const digest=link(this.registerId,row.sequence,predecessor,row.challenge,row.outcome,
      packet,proof,row.signature,row.event_hash);
   if(digest!==row.recovery_hash)deny("signed recovery chain altered");
   predecessor=digest;
  }
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     externalHead.hash!==predecessor)
   deny("externally pinned recovery rollback");
  const q=this.db.prepare("SELECT * FROM v221_quarantine WHERE singleton=1").get();
  if(q){
   const original=JSON.parse(q.local_packet_json),remote=JSON.parse(q.remote_packet_json);
   const {verifyReceipt}=require("./v219-independent-epoch-publications");
   verifyReceipt(original,trust);
   const journal=this.db.prepare("SELECT * FROM v220_retrievals WHERE challenge=?").get(q.challenge);
   if(!journal||q.reason!=="SIGNED_RECOVERY_PACKET_SPLIT_VIEW"||
      JSON.stringify(original)===JSON.stringify(remote))
    deny("recovery split evidence altered");
   verifyResponse({packet:remote,proof:JSON.parse(q.remote_proof_json),
      signature:q.remote_signature},trust,journal.witness_id,journal.publication_id,q.challenge);
   return Object.freeze({verdict:"SIGNED_RECOVERY_CONFLICT_QUARANTINED",
     recovered:rows.length,authorization:"DENY"});
  }
  return Object.freeze({verdict:"SIGNED_OFFLINE_RECOVERY_CHAIN_AUDITED_ONLY",
    recovered:rows.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,link,DurableReceiptRecovery};
