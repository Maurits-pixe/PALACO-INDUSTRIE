"use strict";
// v219: offline-verified independently signed witness publication receipts.
// No remote service or externally durable publication is asserted by this module.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {EpochCheckpointIssuer}=require("./v218-epoch-checkpoint-issuance");
const {keys}=require("./v216-witness-succession");
const DOMAIN="PALACO-INDUSTRIE/v219/independent-epoch-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(s){if(typeof s!=="string"||!ID.test(s))deny("invalid identity");return s;}
function hex(s){if(typeof s!=="string"||!HEX.test(s))deny("invalid SHA-256 digest");return s;}
function num(s){if(!Number.isSafeInteger(s)||s<1)deny("invalid checkpoint revision");return s;}
function obj(s){return s!==null&&typeof s==="object"&&!Array.isArray(s);}
function enc(x){return Buffer.from(JSON.stringify(x),"utf8");}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function genesis(registerId,v218Genesis){return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v218Genesis)]));}
function receiptBytes(r){
 if(!obj(r)||r.domain!==DOMAIN||r.authorization!=="DENY")
  deny("invalid independent receipt domain or authorization");
 return enc([DOMAIN,"WITNESS_RECEIPT",id(r.registerId),id(r.witnessId),
  num(r.revision),num(r.epoch),hex(r.checkpointHash),id(r.publicationId),"DENY"]);
}
function witnessTrust(trust){
 if(!obj(trust)||!Array.isArray(trust.witnesses)||trust.witnesses.length<2||
    trust.witnesses.length>16)deny("two independently trusted receipt witnesses required");
 return keys(trust);
}
function verifyReceipt(packet,trust){
 if(!obj(packet)||!obj(packet.receipt))deny("malformed external publication receipt");
 const message=receiptBytes(packet.receipt),roster=witnessTrust(trust);
 const key=roster.get(packet.receipt.witnessId);
 if(!key)deny("untrusted receipt witness");
 if(typeof packet.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(packet.signature))
  deny("invalid publication receipt signature encoding");
 const sig=Buffer.from(packet.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==packet.signature||
    !verify(null,message,key.key,sig))deny("publication receipt signature mismatch");
 return Object.freeze({...packet.receipt,receiptDigest:sha(message)});
}
function eventHash(registerId,sequence,previous,kind,packet){
 if(!Number.isSafeInteger(sequence)||sequence<1||!["RECEIPT","CONFLICT"].includes(kind))
  deny("invalid publication event");
 return sha(enc([DOMAIN,"EVENT",id(registerId),sequence,hex(previous),kind,
   sha(enc(packet))]));
}
class IndependentEpochPublications{
 constructor(issuer){
  if(!(issuer instanceof EpochCheckpointIssuer))deny("v218 issuer required");
  this.issuer=issuer;this.db=issuer.db;this.registerId=issuer.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v219_events(
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    kind TEXT NOT NULL,packet_json TEXT NOT NULL,
    previous_hash TEXT NOT NULL,event_hash TEXT NOT NULL UNIQUE
  );
  CREATE TABLE IF NOT EXISTS v219_receipts(
    publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
    revision INTEGER NOT NULL,epoch INTEGER NOT NULL,
    checkpoint_hash TEXT NOT NULL,receipt_digest TEXT NOT NULL,
    event_sequence INTEGER NOT NULL UNIQUE,
    UNIQUE(witness_id,revision)
  );
  CREATE TABLE IF NOT EXISTS v219_quarantine(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    reason TEXT NOT NULL,event_sequence INTEGER NOT NULL,
    expected_hash TEXT NOT NULL,observed_hash TEXT NOT NULL
  );`);
 }
 head(pins){const last=this.db.prepare(
  "SELECT sequence,event_hash FROM v219_events ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({sequence:last?.sequence??0,hash:last?.event_hash??
    genesis(this.registerId,pins.v215.hash)});
 }
 state(pins){
  const q=this.db.prepare("SELECT reason FROM v219_quarantine WHERE singleton=1").get();
  return Object.freeze({status:q?"QUARANTINED":"HOLD",reason:q?.reason??null,
   ...this.head(pins),authorization:"DENY"});
 }
 _verifyChain(pins){
  if(!obj(pins)||!obj(pins.v218)||!obj(pins.v217)||
   !obj(pins.v216)||!obj(pins.v215))deny("missing independently retained pins");
  this.issuer.audit(pins.v218,pins.v217,pins.v216,pins.v215,pins.incidentTrust);
 }
 _independentWitnesses(trust,pins){
  const witnesses=witnessTrust(trust),epoch=this.issuer.epochs;
  const all=epoch.db.prepare("SELECT trust_json FROM v217_epochs").all();
  const reserved=new Set();
  for(const record of all){
   for(const v of keys(JSON.parse(record.trust_json)).values())reserved.add(v.fp);
  }
  for(const v of keys(epoch.succession.initialTrust).values())reserved.add(v.fp);
  for(const value of witnesses.values()){
   if(reserved.has(value.fp))deny("publication witness reuses checkpoint signer key");
  }
  return witnesses;
 }
 _local(revision){
  const row=this.db.prepare("SELECT * FROM v218_checkpoints WHERE revision=?").get(revision);
  return row?{...row,checkpoint:JSON.parse(row.checkpoint_json)}:null;
 }
 receive(packet,trust,pins){
  const receipt=verifyReceipt(packet,trust);
  this._verifyChain(pins);this._independentWitnesses(trust,pins);
  if(receipt.registerId!==this.registerId)deny("publication register mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v219_quarantine WHERE singleton=1").get())
    deny("independent publication conflict quarantine persists");
   if(this.db.prepare("SELECT 1 FROM v219_receipts WHERE publication_id=?").get(receipt.publicationId))
    deny("publication ID already consumed");
   if(this.db.prepare("SELECT 1 FROM v219_receipts WHERE witness_id=? AND revision=?")
      .get(receipt.witnessId,receipt.revision))
    deny("same witness/revision receipt replay");
   const local=this._local(receipt.revision);
   if(!local)deny("unsigned or absent local epoch checkpoint");
   const disagreement=receipt.checkpointHash!==local.checkpoint_hash||
     receipt.epoch!==local.epoch;
   const previous=this.head(pins),sequence=previous.sequence+1;
   const kind=disagreement?"CONFLICT":"RECEIPT";
   const event=eventHash(this.registerId,sequence,previous.hash,kind,packet);
   this.db.prepare("INSERT INTO v219_events VALUES(?,?,?,?,?)").run(
    sequence,kind,JSON.stringify(packet),previous.hash,event);
   if(disagreement){
    this.db.prepare("INSERT INTO v219_quarantine VALUES(1,?,?,?,?)").run(
      "SIGNED_EPOCH_CHECKPOINT_SPLIT_VIEW",sequence,local.checkpoint_hash,receipt.checkpointHash);
   }else{
    this.db.prepare("INSERT INTO v219_receipts VALUES(?,?,?,?,?,?,?)").run(
     receipt.publicationId,receipt.witnessId,receipt.revision,receipt.epoch,
     receipt.checkpointHash,receipt.receiptDigest,sequence);
   }
   this.db.exec("COMMIT");
   return Object.freeze({verdict:disagreement?"SIGNED_EPOCH_SPLIT_VIEW_QUARANTINED":
    "SIGNED_INDEPENDENT_RECEIPT_RECORDED_ONLY",eventHash:event,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead,trust,pins){
  this._verifyChain(pins);this._independentWitnesses(trust,pins);
  const rows=this.db.prepare("SELECT * FROM v219_events ORDER BY sequence").all();
  const receipts=this.db.prepare("SELECT * FROM v219_receipts").all();
  const recorded=new Map(receipts.map(r=>[r.event_sequence,r]));
  const usedIds=new Set(),usedWitness=new Set();
  let predecessor=genesis(this.registerId,pins.v215.hash),conflicts=0;
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json);
   const p=verifyReceipt(packet,trust);
   const local=this._local(p.revision);
   if(!local||p.registerId!==this.registerId||
      row.sequence!==i+1||row.previous_hash!==predecessor||
      row.event_hash!==eventHash(this.registerId,row.sequence,predecessor,row.kind,packet))
    deny("publication event history missing or mutated");
   if(usedIds.has(p.publicationId))deny("duplicated publication ID in history");
   usedIds.add(p.publicationId);
   const same=p.checkpointHash===local.checkpoint_hash&&p.epoch===local.epoch;
   if(row.kind===(same?"RECEIPT":"CONFLICT")&&same){
    const record=recorded.get(row.sequence),index=p.witnessId+":"+p.revision;
    if(!record||usedWitness.has(index)||record.publication_id!==p.publicationId||
      record.witness_id!==p.witnessId||record.revision!==p.revision||
      record.epoch!==p.epoch||record.checkpoint_hash!==p.checkpointHash||
      record.receipt_digest!==p.receiptDigest)
     deny("historical signed receipt archive altered");
    usedWitness.add(index);recorded.delete(row.sequence);
   }else if(!same&&row.kind==="CONFLICT"){
    conflicts++;
    if(recorded.has(row.sequence))deny("conflicting receipt incorrectly accepted");
   }else deny("publication event classification tampered");
   predecessor=row.event_hash;
  }
  if(recorded.size)deny("orphaned historical receipt");
  if(!obj(externalHead)||externalHead.sequence!==rows.length||
     hex(externalHead.hash)!==predecessor)
   deny("externally pinned publication history rollback or replacement");
  const quarantine=this.db.prepare("SELECT * FROM v219_quarantine WHERE singleton=1").get();
  if(conflicts){
   if(conflicts!==1||!quarantine||quarantine.reason!=="SIGNED_EPOCH_CHECKPOINT_SPLIT_VIEW")
    deny("signed conflict quarantine missing");
   const conflicted=rows[quarantine.event_sequence-1];
   const p=verifyReceipt(JSON.parse(conflicted.packet_json),trust);
   if(conflicted.kind!=="CONFLICT"||quarantine.expected_hash!==this._local(p.revision).checkpoint_hash||
      quarantine.observed_hash!==p.checkpointHash)
    deny("signed conflict quarantine evidence mutated");
   return Object.freeze({verdict:"SIGNED_PUBLICATION_CONFLICT_QUARANTINED",
    events:rows.length,authorization:"DENY"});
  }
  if(quarantine)deny("unexpected quarantine without signed conflict");
  const last=this.issuer.head(pins.v215);
  const confirmed=new Set(receipts.filter(x=>x.revision===last.revision).map(x=>x.witness_id));
  if(confirmed.size<2)deny("two independent publication witnesses required for latest checkpoint");
  return Object.freeze({verdict:"HISTORICAL_INDEPENDENT_EPOCH_RECEIPTS_VERIFIED_ONLY",
   witnesses:confirmed.size,events:rows.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,receiptBytes,verifyReceipt,eventHash,IndependentEpochPublications};
