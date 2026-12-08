"use strict";
// v218 — new epoch-aware incident checkpoint records signed by the historical
// roster of the issuing epoch. Does not alter v215 immutable checkpoint format.
const {createHash,verify}=require("node:crypto");
const {HistoricalEpochTrust}=require("./v217-historical-epoch-trust");
const {keys,rosterDigest}=require("./v216-witness-succession");
const DOMAIN="PALACO-INDUSTRIE/v218/epoch-aware-incident-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid SHA-256 digest");return v;}
function num(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid sequence");return v;}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function genesis(registerId,v215Hash){return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v215Hash)]));}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("invalid epoch checkpoint domain");
 return enc([DOMAIN,"EPOCH_CHECKPOINT",id(cp.registerId),num(cp.revision),
  hex(cp.previousCheckpoint),num(cp.epoch),hex(cp.epochHash),
  hex(cp.rosterDigest),num(cp.incidentRevision),hex(cp.incidentHash),"DENY"]);
}
function verifySignatures(cp,receipts,trust){
 const available=keys(trust);
 if(cp.rosterDigest!==rosterDigest(trust))deny("wrong epoch signer roster");
 if(!Array.isArray(receipts)||receipts.length<2||receipts.length>available.size)
  deny("two epoch checkpoint signers required");
 const used=new Set();
 for(const r of receipts){
  if(!obj(r))deny("malformed checkpoint signature");
  const name=id(r.witnessId);
  if(!available.has(name)||used.has(name))deny("duplicate or expired epoch signer");
  used.add(name);
  if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))
   deny("invalid epoch checkpoint signature encoding");
  const sig=Buffer.from(r.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==r.signature||
    !verify(null,bytes(cp),available.get(name).key,sig))
   deny("invalid epoch checkpoint signature");
 }
 return used.size;
}
class EpochCheckpointIssuer{
 constructor(epochs){
  if(!(epochs instanceof HistoricalEpochTrust))deny("v217 historical trust required");
  this.epochs=epochs;this.db=epochs.db;this.registerId=epochs.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v218_checkpoints(
   revision INTEGER PRIMARY KEY CHECK(revision>0),
   epoch INTEGER NOT NULL UNIQUE,
   checkpoint_json TEXT NOT NULL,signatures_json TEXT NOT NULL,
   checkpoint_hash TEXT NOT NULL UNIQUE
  );`);
 }
 _context(v217Pin,v216Pin,v215Pin,incidentTrust){
  this.epochs.audit(v217Pin,v216Pin,v215Pin,incidentTrust);
  const base=this.epochs._base(v216Pin,v215Pin,incidentTrust);
  const state=this.epochs._replay(base);
  if(state.head.epoch<1)deny("no authenticated witness generation");
  return state;
 }
 head(v215Pin){
  const last=this.db.prepare("SELECT revision,checkpoint_hash FROM v218_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:last?.revision??0,
   hash:last?.checkpoint_hash??genesis(this.registerId,v215Pin.hash)});
 }
 candidate(externalPrevious,v217Pin,v216Pin,v215Pin,incidentTrust){
  const state=this._context(v217Pin,v216Pin,v215Pin,incidentTrust);
  const last=this.head(v215Pin);
  if(!obj(externalPrevious)||externalPrevious.revision!==last.revision||
     externalPrevious.hash!==last.hash)deny("external epoch checkpoint predecessor mismatch");
  const lastRow=this.db.prepare("SELECT epoch FROM v218_checkpoints ORDER BY revision DESC LIMIT 1").get();
  if((lastRow?.epoch??0)>=state.head.epoch)
   deny("current witness epoch already issued a checkpoint");
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,revision:last.revision+1,
   previousCheckpoint:last.hash,epoch:state.head.epoch,epochHash:state.head.hash,
   rosterDigest:rosterDigest(state.trust),
   incidentRevision:v215Pin.revision,incidentHash:v215Pin.hash,authorization:"DENY"});
 }
 append(cp,signatures,externalPrevious,v217Pin,v216Pin,v215Pin,incidentTrust){
  const state=this._context(v217Pin,v216Pin,v215Pin,incidentTrust);
  verifySignatures(cp,signatures,state.trust);
  const expected=this.candidate(externalPrevious,v217Pin,v216Pin,v215Pin,incidentTrust);
  if(JSON.stringify(cp)!==JSON.stringify(expected))
   deny("epoch checkpoint not bound to active generation or incident");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.candidate(externalPrevious,v217Pin,v216Pin,v215Pin,incidentTrust);
   if(JSON.stringify(fresh)!==JSON.stringify(cp))
    deny("concurrent epoch checkpoint update");
   const hash=sha(bytes(cp));
   this.db.prepare("INSERT INTO v218_checkpoints VALUES(?,?,?, ?,?)")
    .run(cp.revision,cp.epoch,JSON.stringify(cp),JSON.stringify(signatures),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"EPOCH_BOUND_INCIDENT_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,epoch:cp.epoch,hash,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead,v217Pin,v216Pin,v215Pin,incidentTrust){
  const state=this._context(v217Pin,v216Pin,v215Pin,incidentTrust);
  const records=this.db.prepare("SELECT * FROM v218_checkpoints ORDER BY revision").all();
  const byEpoch=new Map(state.records.map(r=>[r.epoch,r]));
  let previous=genesis(this.registerId,v215Pin.hash),lastEpoch=0;
  for(let i=0;i<records.length;i++){
   const r=records[i],cp=JSON.parse(r.checkpoint_json),epoch=byEpoch.get(cp.epoch);
   if(!epoch||r.revision!==i+1||cp.revision!==r.revision||
     cp.registerId!==this.registerId||cp.epoch<=lastEpoch||cp.epoch!==r.epoch||
     cp.previousCheckpoint!==previous||
     cp.epochHash!==epoch.epoch_hash||
     cp.incidentRevision!==v215Pin.revision||cp.incidentHash!==v215Pin.hash||
     r.checkpoint_hash!==sha(bytes(cp)))
    deny("historical epoch checkpoint lineage changed");
   const trust=JSON.parse(epoch.trust_json);
   verifySignatures(cp,JSON.parse(r.signatures_json),trust);
   previous=r.checkpoint_hash;lastEpoch=cp.epoch;
  }
  if(!obj(externalHead)||externalHead.revision!==records.length||
     externalHead.hash!==previous)deny("externally pinned epoch checkpoint rollback");
  if(records.length&&this.epochs.succession.checkpoints.guard.registry.state().status!=="QUARANTINED")
   deny("quarantine removed after signed epoch checkpoint");
  return Object.freeze({verdict:"HISTORICAL_EPOCH_CHECKPOINT_REPLAY_VERIFIED_ONLY",
   checkpoints:records.length,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,bytes,verifySignatures,EpochCheckpointIssuer};
