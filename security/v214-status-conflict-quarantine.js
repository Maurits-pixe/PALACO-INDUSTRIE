"use strict";
// v214: signed remote status conflicts -> durable quarantine + linked evidence.
// No retry, no release, no authorization and no external permanence claim.
const {createHash}=require("node:crypto");
const {RemoteStatusInquiry,verifyStatus,inquiryTransport}=require("./v213-remote-status-inquiry");
const {verifyReceipt}=require("./v209-witness-publication");
const DOMAIN="PALACO-INDUSTRIE/v214/signed-status-conflict-chain/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(s){if(typeof s!=="string"||!ID.test(s))deny("invalid identity");return s;}
function hex(s){if(typeof s!=="string"||!HEX.test(s))deny("invalid digest");return s;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function hash(bytes){return createHash("sha256").update(bytes).digest("hex");}
function encoded(value){return Buffer.from(JSON.stringify(value),"utf8");}
function genesis(registerId){return hash(encoded([DOMAIN,"GENESIS",id(registerId)]));}
function link(registerId,sequence,previous,reason,oldProof,newProof){
 if(!Number.isSafeInteger(sequence)||sequence<1)deny("invalid incident sequence");
 return hash(encoded([DOMAIN,"INCIDENT",id(registerId),sequence,hex(previous),
  id(reason),hash(encoded(oldProof)),hash(encoded(newProof))]));
}
function signedStatusProof(challenge,envelope){
 return {kind:"STATUS",challenge:id(challenge),status:envelope.status,
  signature:envelope.signature};
}
function signedReceiptProof(packet){
 return {kind:"RECEIPT",receipt:packet.receipt,signature:packet.signature};
}
function verifyProof(proof,row,trust){
 if(!obj(proof))deny("invalid incident evidence");
 if(proof.kind==="STATUS"){
  const outcome=verifyStatus({status:proof.status,signature:proof.signature},
   row,id(proof.challenge),trust);
  return Object.freeze({kind:"STATUS",status:outcome.status,
   receiptDigest:outcome.receiptDigest});
 }
 if(proof.kind==="RECEIPT"){
  const outcome=verifyReceipt({receipt:proof.receipt,signature:proof.signature},trust);
  if(outcome.publicationId!==row.publication_id||outcome.witnessId!==row.witness_id||
     outcome.registerId!==row.register_id||outcome.sequence!==row.archive_sequence||
     outcome.digest!==row.archive_digest)
   deny("incident receipt is not bound to outbound publication");
  return Object.freeze({kind:"RECEIPT",receiptDigest:outcome.receiptDigest});
 }
 deny("unsupported incident proof kind");
}
function conflictReason(oldProof,newProof,row,trust){
 const old=verifyProof(oldProof,row,trust),fresh=verifyProof(newProof,row,trust);
 if(fresh.kind!=="STATUS")deny("new incident evidence must be signed status");
 if(old.kind==="RECEIPT"){
  if(fresh.status==="NOT_FOUND_CLAIM")return "SIGNED_STATUS_DENIES_LOCAL_RECEIPT";
  if(fresh.status==="FOUND_CLAIM"&&fresh.receiptDigest!==old.receiptDigest)
   return "SIGNED_STATUS_RECEIPT_DIGEST_SPLIT";
  return null;
 }
 if(old.status==="UNKNOWN_CLAIM"||fresh.status==="UNKNOWN_CLAIM")return null;
 if(old.status!==fresh.status)return "SIGNED_STATUS_HISTORY_SPLIT";
 if(old.status==="FOUND_CLAIM"&&old.receiptDigest!==fresh.receiptDigest)
  return "SIGNED_STATUS_HISTORY_DIGEST_SPLIT";
 return null;
}
class RemoteConflictQuarantine{
 constructor(inquiry){
  if(!(inquiry instanceof RemoteStatusInquiry))deny("invalid status inquiry");
  this.inquiry=inquiry;this.db=inquiry.db;this.registry=inquiry.journal.registry;
  this.registerId=id(this.registry.registerId);
  this.db.exec(`CREATE TABLE IF NOT EXISTS v214_incidents(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   publication_id TEXT NOT NULL,reason TEXT NOT NULL,
   previous_hash TEXT NOT NULL,old_proof TEXT NOT NULL,
   new_proof TEXT NOT NULL,head_hash TEXT NOT NULL UNIQUE
  );`);
 }
 head(){
  const last=this.db.prepare("SELECT sequence,head_hash FROM v214_incidents ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({sequence:last?.sequence??0,hash:last?.head_hash??genesis(this.registerId)});
 }
 inspect(proof,row,trust){
  // If a valid signed status disagrees with a held signed receipt, preserve
  // both signatures. Otherwise check the complete prior v213 status history.
  const prior=this.db.prepare("SELECT * FROM v209_publications WHERE publication_id=?").get(row.publication_id);
  if(prior){
   const old=signedReceiptProof({receipt:JSON.parse(prior.receipt_json),signature:prior.signature});
   const reason=conflictReason(old,proof,row,trust);
   if(reason)return {reason,old};
  }
  const history=this.db.prepare(`SELECT challenge,response_json,signature
    FROM v213_inquiries WHERE publication_id=? AND status<>'UNCERTAIN' ORDER BY challenge`).all(row.publication_id);
  for(const entry of history){
   const old=signedStatusProof(entry.challenge,{status:JSON.parse(entry.response_json),
    signature:entry.signature});
   const reason=conflictReason(old,proof,row,trust);
   if(reason)return {reason,old};
  }
  return null;
 }
 quarantine(row,conflict,newProof,trust){
  const {reason,old}=conflict;
  if(conflictReason(old,newProof,row,trust)!==reason)
   deny("stale or inauthentic conflict proof");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v209_conflicts WHERE singleton=1").get())
    deny("existing conflict quarantine persists");
   const previous=this.head(),sequence=previous.sequence+1;
   const headHash=link(this.registerId,sequence,previous.hash,reason,old,newProof);
   this.db.prepare("INSERT INTO v214_incidents VALUES(?,?,?,?,?,?,?)")
    .run(sequence,row.publication_id,reason,previous.hash,
     JSON.stringify(old),JSON.stringify(newProof),headHash);
   this.db.prepare("INSERT INTO v209_conflicts VALUES(1,?,?,?)")
    .run(reason,JSON.stringify(old),JSON.stringify(newProof));
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SIGNED_REMOTE_STATUS_CONFLICT_QUARANTINED",
    sequence,headHash,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 async inquire(config,publicationId,challenge,trust,send=inquiryTransport){
  if(this.registry.state().status==="QUARANTINED")
   deny("split-view quarantine persists");
  const outbound=this.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?")
   .get(id(publicationId));
  if(!outbound)deny("missing outbound publication");
  const wrapped=async(cfg,body)=>{
   const raw=await send(cfg,body);
   if(typeof raw!=="string"||Buffer.byteLength(raw)>16384)
    deny("invalid conflict-check response size");
   let packet;
   try{packet=JSON.parse(raw);}catch{deny("malformed remote status response");}
   // Check signature before ever recording a conflict.
   verifyStatus(packet,outbound,id(challenge),trust);
   const proof=signedStatusProof(challenge,packet);
   const conflict=this.inspect(proof,outbound,trust);
   if(conflict){
    this.quarantine(outbound,conflict,proof,trust);
    deny("signed status conflict quarantined");
   }
   return raw;
  };
  return this.inquiry.inquire(config,publicationId,challenge,trust,wrapped);
 }
 audit(externalHead,trust){
  const rows=this.db.prepare("SELECT * FROM v214_incidents ORDER BY sequence").all();
  let predecessor=genesis(this.registerId);
  for(let i=0;i<rows.length;i++){
   const r=rows[i],attempt=this.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?")
    .get(r.publication_id);
   if(!attempt||r.sequence!==i+1||r.previous_hash!==predecessor)
    deny("incident history gap or altered predecessor");
   const old=JSON.parse(r.old_proof),fresh=JSON.parse(r.new_proof);
   if(conflictReason(old,fresh,attempt,trust)!==r.reason)
    deny("incident reason not supported by signed evidence");
   const calculated=link(this.registerId,r.sequence,r.previous_hash,r.reason,old,fresh);
   if(calculated!==r.head_hash)deny("incident link digest mismatch");
   predecessor=calculated;
  }
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     hex(externalHead.hash)!==predecessor)deny("independent incident head mismatch");
  if(rows.length&&!this.db.prepare("SELECT 1 FROM v209_conflicts WHERE singleton=1").get())
   deny("incident quarantine record missing");
  return Object.freeze({verdict:"LOCAL_SIGNED_INCIDENT_CHAIN_AUDITED_ONLY",
   incidents:rows.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,link,verifyProof,conflictReason,RemoteConflictQuarantine};
