"use strict";
// v225: offline independent publication receipts for v224 signed recovery
// checkpoints. No network publication, no independent physical custody claim.
const {createHash,verify}=require("node:crypto");
const {EpochRecoveryCheckpoints,bytes:checkpointBytes}=require("./v224-epoch-recovery-checkpoints");
const {keys}=require("./v216-witness-succession");
const DOMAIN="PALACO-INDUSTRIE/v225/independent-recovery-checkpoint-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid digest");return v;}
function number(v){if(!Number.isSafeInteger(v)||v<1)deny("invalid positive sequence");return v;}
function encoded(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,v222Hash){
 return sha(encoded([DOMAIN,"GENESIS",id(registerId),hex(v222Hash)]));
}
function receiptBytes(receipt){
 if(!obj(receipt)||receipt.domain!==DOMAIN||receipt.authorization!=="DENY")
  deny("incorrect signed publication receipt domain");
 return encoded([DOMAIN,"RECEIPT",id(receipt.registerId),id(receipt.witnessId),
  id(receipt.publicationId),number(receipt.checkpointRevision),
  number(receipt.generation),hex(receipt.checkpointHash),"DENY"]);
}
function verifyReceipt(packet,trust){
 if(!obj(packet)||!obj(packet.receipt))deny("missing publication receipt packet");
 const receipt=packet.receipt,available=keys(trust);
 if(!available.has(receipt.witnessId))deny("untrusted independent receipt witness");
 if(typeof packet.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(packet.signature))
  deny("malformed publication signature");
 const signature=Buffer.from(packet.signature,"base64"),message=receiptBytes(receipt);
 if(signature.length!==64||signature.toString("base64")!==packet.signature||
    !verify(null,message,available.get(receipt.witnessId).key,signature))
  deny("invalid independent publication signature");
 return Object.freeze({...receipt,receiptDigest:sha(message)});
}
function eventHash(registerId,sequence,previous,kind,packet){
 if(!["RECEIPT","CONFLICT"].includes(kind))deny("unknown publication event");
 return sha(encoded([DOMAIN,"EVENT",id(registerId),number(sequence),
  hex(previous),kind,sha(encoded(packet))]));
}
class RecoveryCheckpointPublications{
 constructor(checkpoints){
  if(!(checkpoints instanceof EpochRecoveryCheckpoints))
   deny("authenticated v224 recovery checkpoint issuer required");
  this.checkpoints=checkpoints;this.db=checkpoints.db;this.registerId=checkpoints.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v225_events(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   event_type TEXT NOT NULL CHECK(event_type IN ('RECEIPT','CONFLICT')),
   packet_json TEXT NOT NULL,previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v225_receipts(
   publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
   checkpoint_revision INTEGER NOT NULL,generation INTEGER NOT NULL,
   checkpoint_hash TEXT NOT NULL,receipt_digest TEXT NOT NULL,
   event_sequence INTEGER NOT NULL UNIQUE,
   UNIQUE(witness_id,checkpoint_revision)
  );
  CREATE TABLE IF NOT EXISTS v225_quarantine(
   singleton INTEGER PRIMARY KEY CHECK(singleton=1),
   reason TEXT NOT NULL,event_sequence INTEGER NOT NULL,
   expected_hash TEXT NOT NULL,observed_hash TEXT NOT NULL
  );`);
 }
 head(v222Pin){
  const row=this.db.prepare("SELECT sequence,event_hash FROM v225_events ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({sequence:row?.sequence??0,hash:row?.event_hash??
    genesis(this.registerId,v222Pin.hash)});
 }
 _sourceSeparation(trust,receiptTrust){
  const candidate=keys(trust),retired=new Set();
  for(const entry of keys(receiptTrust).values())retired.add(entry.fp);
  const successor=this.checkpoints.succession;
  for(const entry of keys(successor.initialTrust).values())retired.add(entry.fp);
  for(const roster of successor.state().rosters){
   for(const entry of keys(roster).values())retired.add(entry.fp);
  }
  for(const entry of keys(this.checkpoints.checkpoints.recovery.registry.issuer.epochs.succession.initialTrust).values())
   retired.add(entry.fp);
  for(const row of this.db.prepare("SELECT trust_json FROM v217_epochs").all()){
   for(const entry of keys(JSON.parse(row.trust_json)).values())retired.add(entry.fp);
  }
  for(const entry of candidate.values()){
   if(retired.has(entry.fp))deny("publication key overlaps recovery or historical checkpoint signer");
  }
 }
 _chain(v224Pin,v223Pin,v222Pin,receiptTrust,pins){
  this.checkpoints.audit(v224Pin,v223Pin,v222Pin,receiptTrust,pins);
 }
 _checkpoint(revision){
  const row=this.db.prepare("SELECT * FROM v224_checkpoints WHERE revision=?").get(revision);
  return row?{...row,checkpoint:JSON.parse(row.checkpoint_json)}:null;
 }
 receive(packet,trust,externalHead,v224Pin,v223Pin,v222Pin,receiptTrust,pins){
  this._sourceSeparation(trust,receiptTrust);
  const receipt=verifyReceipt(packet,trust);
  this._chain(v224Pin,v223Pin,v222Pin,receiptTrust,pins);
  if(receipt.registerId!==this.registerId)deny("receipt register mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v225_quarantine WHERE singleton=1").get())
    deny("signed recovery publication quarantine persists");
   const head=this.head(v222Pin);
   if(!obj(externalHead)||externalHead.sequence!==head.sequence||
      externalHead.hash!==head.hash)deny("independently pinned publication predecessor mismatch");
   if(this.db.prepare("SELECT 1 FROM v225_receipts WHERE publication_id=?").get(receipt.publicationId))
    deny("duplicate publication ID");
   if(this.db.prepare("SELECT 1 FROM v225_receipts WHERE witness_id=? AND checkpoint_revision=?")
     .get(receipt.witnessId,receipt.checkpointRevision))
    deny("one witness cannot submit another receipt for same checkpoint");
   if(this.db.prepare("SELECT 1 FROM v225_events WHERE packet_json=?").get(JSON.stringify(packet)))
    deny("duplicate historical publication evidence");
   const local=this._checkpoint(receipt.checkpointRevision);
   if(!local)deny("unknown local signed recovery checkpoint");
   const conflict=receipt.checkpointHash!==local.checkpoint_hash||
     receipt.generation!==local.generation;
   const kind=conflict?"CONFLICT":"RECEIPT",sequence=head.sequence+1;
   const hash=eventHash(this.registerId,sequence,head.hash,kind,packet);
   this.db.prepare("INSERT INTO v225_events VALUES(?,?,?,?,?)").run(
    sequence,kind,JSON.stringify(packet),head.hash,hash);
   if(conflict){
    this.db.prepare("INSERT INTO v225_quarantine VALUES(1,?,?,?,?)").run(
     "SIGNED_RECOVERY_CHECKPOINT_SPLIT_VIEW",sequence,local.checkpoint_hash,receipt.checkpointHash);
   }else{
    this.db.prepare("INSERT INTO v225_receipts VALUES(?,?,?,?,?,?,?)").run(
     receipt.publicationId,receipt.witnessId,receipt.checkpointRevision,
     receipt.generation,receipt.checkpointHash,receipt.receiptDigest,sequence);
   }
   this.db.exec("COMMIT");
   return Object.freeze({verdict:conflict?"SIGNED_RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED":
    "SIGNED_INDEPENDENT_RECOVERY_RECEIPT_RECORDED_ONLY",
    sequence,hash,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalHead,trust,v224Pin,v223Pin,v222Pin,receiptTrust,pins){
  this._sourceSeparation(trust,receiptTrust);
  this._chain(v224Pin,v223Pin,v222Pin,receiptTrust,pins);
  const rows=this.db.prepare("SELECT * FROM v225_events ORDER BY sequence").all();
  const stored=this.db.prepare("SELECT * FROM v225_receipts").all();
  const bySequence=new Map(stored.map(x=>[x.event_sequence,x]));
  let previous=genesis(this.registerId,v222Pin.hash),conflicts=0;
  let conflicting=null;
  const publications=new Set(),witnessRevisions=new Set();
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json);
   const r=verifyReceipt(packet,trust),local=this._checkpoint(r.checkpointRevision);
   if(!local||r.registerId!==this.registerId||
      row.sequence!==i+1||row.previous_hash!==previous||
      row.event_hash!==eventHash(this.registerId,row.sequence,previous,row.event_type,packet)||
      publications.has(r.publicationId))
    deny("historical signed publication event altered");
   publications.add(r.publicationId);
   const matching=r.checkpointHash===local.checkpoint_hash&&r.generation===local.generation;
   if(matching&&row.event_type==="RECEIPT"){
    const entry=bySequence.get(row.sequence),index=r.witnessId+":"+r.checkpointRevision;
    if(!entry||witnessRevisions.has(index)||
       entry.publication_id!==r.publicationId||entry.witness_id!==r.witnessId||
       entry.checkpoint_revision!==r.checkpointRevision||entry.generation!==r.generation||
       entry.checkpoint_hash!==r.checkpointHash||entry.receipt_digest!==r.receiptDigest)
     deny("historical publication receipt index altered");
    witnessRevisions.add(index);bySequence.delete(row.sequence);
   }else if(!matching&&row.event_type==="CONFLICT"){
    conflicts++;conflicting={row,receipt:r,local};
    if(bySequence.has(row.sequence))deny("conflicting receipt incorrectly accepted");
   }else deny("signed publication event contradicts local checkpoint classification");
   if(conflicts&&i!==rows.length-1)
    deny("publication occurred after permanent signed conflict");
   previous=row.event_hash;
  }
  if(bySequence.size)deny("orphaned independent publication receipt");
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     externalHead.hash!==previous)deny("externally pinned publication receipt rollback");
  const quarantine=this.db.prepare("SELECT * FROM v225_quarantine WHERE singleton=1").get();
  if(conflicts){
   if(conflicts!==1||!quarantine||quarantine.reason!=="SIGNED_RECOVERY_CHECKPOINT_SPLIT_VIEW"||
      quarantine.event_sequence!==conflicting.row.sequence||
      quarantine.expected_hash!==conflicting.local.checkpoint_hash||
      quarantine.observed_hash!==conflicting.receipt.checkpointHash)
    deny("signed recovery publication quarantine removed or altered");
   return Object.freeze({verdict:"RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED",
    events:rows.length,authorization:"DENY"});
  }
  if(quarantine)deny("unexpected quarantine without signed conflict evidence");
  const latest=this._checkpoint(v224Pin.revision);
  const distinct=new Set(stored.filter(x=>x.checkpoint_revision===v224Pin.revision&&
   x.checkpoint_hash===latest?.checkpoint_hash).map(x=>x.witness_id));
  if(!latest||distinct.size<2)deny("two independent recovery publication witnesses required");
  return Object.freeze({verdict:"HISTORICAL_INDEPENDENT_RECOVERY_RECEIPTS_VERIFIED_ONLY",
   events:rows.length,witnesses:distinct.size,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,receiptBytes,verifyReceipt,eventHash,RecoveryCheckpointPublications};
