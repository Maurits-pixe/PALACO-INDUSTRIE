"use strict";
// v212: durable outbound attempt journal and non-replaying local evidence recovery.
// Never interprets signed remote storage claims as independently proven durability.
const {createHash}=require("node:crypto");
const {requestBytes}=require("./v210-https-witness-transport");
const {publishMutual,auditAcknowledgement,clientIdentity}=require("./v211-mutual-tls-witness");
const {verifyReceipt}=require("./v209-witness-publication");
const DOMAIN="PALACO-INDUSTRIE/v212/uncertain-witness-delivery/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid hash");return v;}
function object(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function hash(bytes){return createHash("sha256").update(bytes).digest("hex");}
class WitnessDeliveryJournal{
 constructor(registry){
  if(!registry||!registry.db||typeof registry.receive!=="function"||
     typeof registry.state!=="function")deny("missing publication registry");
  this.registry=registry;this.db=registry.db;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v212_attempts(
    publication_id TEXT PRIMARY KEY,
    witness_id TEXT NOT NULL,register_id TEXT NOT NULL,
    archive_sequence INTEGER NOT NULL,archive_digest TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('UNCERTAIN','LOCAL_VERIFIED')),
    receipt_digest TEXT
  );
  CREATE TABLE IF NOT EXISTS v211_remote_acks(
    publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,storage_id TEXT NOT NULL,
    ack_json TEXT NOT NULL,signature TEXT NOT NULL
  );`);
 }
 stage(config,head,publicationId){
  const peer=clientIdentity(config),request=requestBytes(head,publicationId);
  id(publicationId);
  if(this.registry.state().status==="QUARANTINED")deny("split-view quarantine persists");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v212_attempts WHERE publication_id=?").get(publicationId))
    deny("outbound publication ID already consumed");
   if(this.db.prepare("SELECT 1 FROM v209_publications WHERE publication_id=?").get(publicationId)||
      this.db.prepare("SELECT 1 FROM v211_remote_acks WHERE publication_id=?").get(publicationId))
    deny("prior publication evidence already exists");
   this.db.prepare("INSERT INTO v212_attempts VALUES(?,?,?,?,?,?,'UNCERTAIN',NULL)")
    .run(publicationId,peer.witnessId,head.registerId,head.sequence,
     head.digest,hash(request));
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  return Object.freeze({verdict:"OUTBOUND_PUBLICATION_RESERVED_NO_RETRY",
   publicationId,requestHash:hash(request),authorization:"DENY"});
 }
 evidence(publicationId,trust){
  const row=this.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(id(publicationId));
  if(!row)deny("unrecognized publication attempt");
  const receipt=this.db.prepare("SELECT * FROM v209_publications WHERE publication_id=?").get(publicationId);
  const ack=this.db.prepare("SELECT * FROM v211_remote_acks WHERE publication_id=?").get(publicationId);
  if(!receipt&&ack)deny("orphaned acknowledgement without publication");
  if(receipt){
   const verified=verifyReceipt({receipt:JSON.parse(receipt.receipt_json),
    signature:receipt.signature},trust);
   if(verified.publicationId!==row.publication_id||
      verified.witnessId!==row.witness_id||
      verified.registerId!==row.register_id||
      verified.sequence!==row.archive_sequence||
      verified.digest!==row.archive_digest||
      verified.receiptDigest!==receipt.receipt_digest)
    deny("outbound journal and durable receipt mismatch");
   const calculated=hash(requestBytes({
    registerId:row.register_id,sequence:row.archive_sequence,
    digest:row.archive_digest},row.publication_id));
   if(calculated!==row.request_hash)deny("outbound request digest mismatch");
  }
  if(ack){
   const audited=auditAcknowledgement(this.registry,publicationId,trust);
   if(audited.authorization!=="DENY"||!receipt)deny("unsafe acknowledgement state");
   if(row.receipt_digest!==null&&row.receipt_digest!==receipt.receipt_digest)
    deny("changed acknowledged receipt digest");
  }
  if(row.state==="LOCAL_VERIFIED"&&!ack)
   deny("completed outbound claim archive missing");
  return Object.freeze({verdict:ack?"LOCAL_SIGNED_CLAIM_VERIFIED":
    receipt?"PARTIAL_LOCAL_RECEIPT_ONLY":"OUTBOUND_DELIVERY_INDETERMINATE",
   publicationId,state:row.state,authorization:"DENY"});
 }
 reconcileLocal(publicationId,trust){
  const observed=this.evidence(publicationId,trust);
  if(observed.verdict!=="LOCAL_SIGNED_CLAIM_VERIFIED")return observed;
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const row=this.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
   const receipt=this.db.prepare("SELECT receipt_digest FROM v209_publications WHERE publication_id=?")
    .get(publicationId);
   if(!row||!receipt||row.state!=="UNCERTAIN"&&row.state!=="LOCAL_VERIFIED")
    deny("publication reconciliation state changed");
   this.db.prepare("UPDATE v212_attempts SET state='LOCAL_VERIFIED',receipt_digest=? WHERE publication_id=?")
    .run(receipt.receipt_digest,publicationId);
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  return Object.freeze({verdict:"LOCALLY_VERIFIED_SIGNED_CLAIM_ONLY",
   publicationId,authorization:"DENY"});
 }
 async deliver(config,head,publicationId,trust,send){
  this.stage(config,head,publicationId);
  // An error, process crash or timeout leaves an UNCERTAIN marker. Never resend
  // a committed publicationId, regardless of what the remote service might have done.
  const result=await publishMutual(config,head,publicationId,trust,this.registry,send);
  if(result.verdict!=="SIGNED_REMOTE_DURABILITY_CLAIM_RECORDED_ONLY")
   deny("unacceptable remote claim");
  return this.reconcileLocal(publicationId,trust);
 }
}
module.exports={DOMAIN,WitnessDeliveryJournal};
