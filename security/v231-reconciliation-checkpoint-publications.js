"use strict";
// v231: offline signed publication claims for v230 epoch reconciliation checkpoints.
// No network publication or off-host custody inference.
const {createHash,verify}=require("node:crypto");
const {keys}=require("./v216-witness-succession");
const {EpochReconciliationCheckpoints}=require("./v230-epoch-reconciliation-checkpoints");
const DOMAIN="PALACO-INDUSTRIE/v231/epoch-reconciliation-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid digest");return v;}
function positive(v){if(!Number.isSafeInteger(v)||v<1)deny("invalid sequence");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,v228Hash){
 return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v228Hash)]));
}
function receiptBytes(receipt){
 if(!obj(receipt)||receipt.domain!==DOMAIN||receipt.authorization!=="DENY")
  deny("incorrect signed reconciliation publication domain");
 return enc([DOMAIN,"RECEIPT",id(receipt.registerId),id(receipt.witnessId),
  id(receipt.publicationId),positive(receipt.checkpointRevision),
  positive(receipt.generation),hex(receipt.checkpointHash),"DENY"]);
}
function verifyReceipt(packet,trust){
 if(!obj(packet)||!obj(packet.receipt))deny("missing signed reconciliation receipt");
 const receipt=packet.receipt,available=keys(trust);
 if(!available.has(receipt.witnessId))deny("untrusted reconciliation publication witness");
 if(typeof packet.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(packet.signature))
  deny("malformed reconciliation publication signature");
 const signature=Buffer.from(packet.signature,"base64"),message=receiptBytes(receipt);
 if(signature.length!==64||signature.toString("base64")!==packet.signature||
    !verify(null,message,available.get(receipt.witnessId).key,signature))
  deny("invalid reconciliation publication signature");
 return Object.freeze({...receipt,receiptDigest:sha(message)});
}
function eventHash(registerId,sequence,previous,kind,packet){
 if(kind!=="RECEIPT"&&kind!=="CONFLICT")deny("invalid receipt event type");
 return sha(enc([DOMAIN,"EVENT",id(registerId),positive(sequence),
  hex(previous),kind,sha(enc(packet))]));
}
class ReconciliationCheckpointPublications{
 constructor(checkpoints){
  if(!(checkpoints instanceof EpochReconciliationCheckpoints))
   deny("authenticated v230 epoch reconciliation checkpoints required");
  this.checkpoints=checkpoints;this.db=checkpoints.db;this.registerId=checkpoints.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v231_events(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   event_type TEXT NOT NULL CHECK(event_type IN ('RECEIPT','CONFLICT')),
   packet_json TEXT NOT NULL,previous_hash TEXT NOT NULL,
   event_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v231_receipts(
   publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
   checkpoint_revision INTEGER NOT NULL,generation INTEGER NOT NULL,
   checkpoint_hash TEXT NOT NULL,receipt_digest TEXT NOT NULL,
   event_sequence INTEGER NOT NULL UNIQUE,
   UNIQUE(witness_id,checkpoint_revision)
  );
  CREATE TABLE IF NOT EXISTS v231_quarantine(
   singleton INTEGER PRIMARY KEY CHECK(singleton=1),
   reason TEXT NOT NULL,event_sequence INTEGER NOT NULL,
   expected_hash TEXT NOT NULL,observed_hash TEXT NOT NULL
  );`);
 }
 head(v228Pin){
  const row=this.db.prepare("SELECT sequence,event_hash FROM v231_events ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({sequence:row?.sequence??0,hash:row?.event_hash??
   genesis(this.registerId,v228Pin.hash)});
 }
 _separation(trust,originalPublicationTrust,anchors){
  this.checkpoints.checkpoints._separation(trust,originalPublicationTrust,anchors);
  const disallowed=new Set();
  for(const entry of keys(originalPublicationTrust).values())disallowed.add(entry.fp);
  const successor=this.checkpoints.succession;
  for(const roster of successor.state().rosters){
   for(const entry of keys(roster).values())disallowed.add(entry.fp);
  }
  for(const entry of keys(trust).values()){
   if(disallowed.has(entry.fp))
    deny("v231 publication signer reuses historical checkpoint or receipt key");
  }
 }
 _chain(v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors){
  this.checkpoints.audit(v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors);
 }
 _checkpoint(revision){
  const row=this.db.prepare("SELECT * FROM v230_checkpoints WHERE revision=?").get(revision);
  return row?{...row,checkpoint:JSON.parse(row.checkpoint_json)}:null;
 }
 receive(packet,trust,externalHead,v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors){
  this._separation(trust,originalPublicationTrust,anchors);
  const receipt=verifyReceipt(packet,trust);
  this._chain(v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors);
  if(receipt.registerId!==this.registerId)deny("wrong reconciliation register");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v231_quarantine WHERE singleton=1").get())
    deny("permanent signed reconciliation publication quarantine persists");
   const head=this.head(v228Pin);
   if(!obj(externalHead)||externalHead.sequence!==head.sequence||
      externalHead.hash!==head.hash)
    deny("externally pinned reconciliation publication predecessor mismatch");
   if(this.db.prepare("SELECT 1 FROM v231_receipts WHERE publication_id=?").get(receipt.publicationId))
    deny("duplicate reconciliation publication ID");
   if(this.db.prepare("SELECT 1 FROM v231_receipts WHERE witness_id=? AND checkpoint_revision=?")
     .get(receipt.witnessId,receipt.checkpointRevision))
    deny("duplicate reconciliation witness for checkpoint");
   if(this.db.prepare("SELECT 1 FROM v231_events WHERE packet_json=?").get(JSON.stringify(packet)))
    deny("replayed signed reconciliation receipt");
   const local=this._checkpoint(receipt.checkpointRevision);
   if(!local||receipt.checkpointRevision>v230Pin.revision)
    deny("unknown signed v230 reconciliation checkpoint");
   const conflict=receipt.checkpointHash!==local.checkpoint_hash||
    receipt.generation!==local.generation;
   const kind=conflict?"CONFLICT":"RECEIPT",sequence=head.sequence+1;
   const hash=eventHash(this.registerId,sequence,head.hash,kind,packet);
   this.db.prepare("INSERT INTO v231_events VALUES(?,?,?,?,?)").run(
    sequence,kind,JSON.stringify(packet),head.hash,hash);
   if(conflict){
    this.db.prepare("INSERT INTO v231_quarantine VALUES(1,?,?,?,?)").run(
     "SIGNED_EPOCH_RECONCILIATION_SPLIT_VIEW",sequence,
     local.checkpoint_hash,receipt.checkpointHash);
   }else{
    this.db.prepare("INSERT INTO v231_receipts VALUES(?,?,?,?,?,?,?)").run(
     receipt.publicationId,receipt.witnessId,receipt.checkpointRevision,
     receipt.generation,receipt.checkpointHash,receipt.receiptDigest,sequence);
   }
   this.db.exec("COMMIT");
   return Object.freeze({verdict:conflict?"SIGNED_EPOCH_RECONCILIATION_SPLIT_VIEW_QUARANTINED":
    "SIGNED_EPOCH_RECONCILIATION_RECEIPT_ARCHIVED_ONLY",
    sequence,hash,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalHead,trust,v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors){
  this._separation(trust,originalPublicationTrust,anchors);
  this._chain(v230Pin,v229Pin,v228Pin,originalPublicationTrust,anchors);
  const rows=this.db.prepare("SELECT * FROM v231_events ORDER BY sequence").all();
  const receipts=this.db.prepare("SELECT * FROM v231_receipts").all();
  const indexed=new Map(receipts.map(r=>[r.event_sequence,r]));
  if(indexed.size!==receipts.length)deny("duplicate indexed receipt sequence");
  let previous=genesis(this.registerId,v228Pin.hash),conflicts=0,lastConflict=null;
  const ids=new Set(),witnessRevisions=new Set();
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json);
   const r=verifyReceipt(packet,trust),local=this._checkpoint(r.checkpointRevision);
   if(!local||r.registerId!==this.registerId||
      r.checkpointRevision>v230Pin.revision||row.sequence!==i+1||
      row.previous_hash!==previous||
      row.event_hash!==eventHash(this.registerId,row.sequence,previous,row.event_type,packet)||
      ids.has(r.publicationId))
    deny("historical signed reconciliation publication history altered");
   ids.add(r.publicationId);
   const valid=r.checkpointHash===local.checkpoint_hash&&r.generation===local.generation;
   if(valid&&row.event_type==="RECEIPT"){
    const entry=indexed.get(row.sequence),index=r.witnessId+":"+r.checkpointRevision;
    if(!entry||witnessRevisions.has(index)||
       entry.publication_id!==r.publicationId||entry.witness_id!==r.witnessId||
       entry.checkpoint_revision!==r.checkpointRevision||
       entry.generation!==r.generation||
       entry.checkpoint_hash!==r.checkpointHash||
       entry.receipt_digest!==r.receiptDigest)
      deny("historical reconciliation receipt index altered");
    witnessRevisions.add(index);indexed.delete(row.sequence);
   }else if(!valid&&row.event_type==="CONFLICT"){
    conflicts++;lastConflict={row,r,local};
    if(indexed.has(row.sequence))deny("conflicting receipt incorrectly indexed");
   }else deny("historical signed reconciliation event classification altered");
   if(conflicts&&i!==rows.length-1)
    deny("receipts admitted after permanent reconciliation conflict");
   previous=row.event_hash;
  }
  if(indexed.size)deny("orphaned reconciliation receipt index");
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     externalHead.hash!==previous)
    deny("externally pinned reconciliation publication rollback");
  const quarantine=this.db.prepare("SELECT * FROM v231_quarantine WHERE singleton=1").get();
  if(conflicts){
   if(conflicts!==1||!quarantine||
      quarantine.reason!=="SIGNED_EPOCH_RECONCILIATION_SPLIT_VIEW"||
      quarantine.event_sequence!==lastConflict.row.sequence||
      quarantine.expected_hash!==lastConflict.local.checkpoint_hash||
      quarantine.observed_hash!==lastConflict.r.checkpointHash)
    deny("signed reconciliation publication quarantine lost or altered");
   return Object.freeze({verdict:"SIGNED_EPOCH_RECONCILIATION_PUBLICATION_QUARANTINED",
    events:rows.length,authorization:"DENY"});
  }
  if(quarantine)deny("unexpected reconciliation quarantine without signed conflict");
  const current=this._checkpoint(v230Pin.revision);
  const distinct=new Set(receipts.filter(x=>x.checkpoint_revision===v230Pin.revision&&
   x.checkpoint_hash===current?.checkpoint_hash).map(x=>x.witness_id));
  if(!current||distinct.size<2)
   deny("two separate signed reconciliation publication witnesses required");
  return Object.freeze({verdict:"HISTORICAL_SIGNED_RECONCILIATION_RECEIPTS_VERIFIED_ONLY",
   events:rows.length,witnesses:distinct.size,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,receiptBytes,verifyReceipt,eventHash,
 ReconciliationCheckpointPublications};
