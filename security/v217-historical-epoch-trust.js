"use strict";
// v217: per-epoch signed checkpoint attestations, multiple witness generations.
// Epochs re-attest a fixed verified v215 incident checkpoint: they do not
// create new v215 checkpoints, release quarantine, or publish externally.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {WitnessSuccession,keys,rosterDigest}=require("./v216-witness-succession");
const DOMAIN="PALACO-INDUSTRIE/v217/historical-epoch-checkpoint-trust/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid SHA-256 digest");return v;}
function num(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid epoch number");return v;}
function object(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function anchorGenesis(registerId,v216Hash){
 return sha(enc([DOMAIN,"GENESIS",id(registerId),hex(v216Hash)]));
}
function epochBytes(p){
 if(!object(p)||p.domain!==DOMAIN||p.authorization!=="DENY")
  deny("invalid epoch attestation domain");
 return enc([DOMAIN,"EPOCH",id(p.registerId),num(p.epoch),
  hex(p.previousEpoch),hex(p.v216Anchor),num(p.checkpointRevision),
  hex(p.checkpointHash),hex(p.rosterDigest),"DENY"]);
}
function handoverBytes(p){
 if(!object(p)||p.domain!==DOMAIN||p.authorization!=="DENY")
  deny("invalid epoch handover domain");
 return enc([DOMAIN,"HANDOVER",id(p.registerId),num(p.epoch),
  hex(p.previousEpoch),hex(p.v216Anchor),num(p.checkpointRevision),
  hex(p.checkpointHash),hex(p.oldRoster),hex(p.newRoster),"DENY"]);
}
function signedQuorum(message,receipts,trust,side){
 const map=keys(trust);
 if(!Array.isArray(receipts)||receipts.length<2||receipts.length>map.size)
  deny("two "+side+" witnesses required");
 const seen=new Set();
 for(const r of receipts){
  if(!object(r))deny("invalid "+side+" signature object");
  const name=id(r.witnessId);
  if(seen.has(name)||!map.has(name))deny("duplicate or untrusted "+side+" signer");
  seen.add(name);
  if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))
   deny("invalid "+side+" signature encoding");
  const sig=Buffer.from(r.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==r.signature||
    !verify(null,message,map.get(name).key,sig))
   deny("invalid "+side+" signature");
 }
 return seen.size;
}
function verifyEpoch(p,receipts,trust){
 if(p.rosterDigest!==rosterDigest(trust))deny("epoch signer roster mismatch");
 signedQuorum(epochBytes(p),receipts,trust,"epoch");
 return true;
}
function verifyHandover(p,oldReceipts,newReceipts,oldTrust,newTrust,retiredNames,retiredFingerprints){
 if(p.oldRoster!==rosterDigest(oldTrust)||p.newRoster!==rosterDigest(newTrust)||
    p.oldRoster===p.newRoster)deny("handover roster mismatch");
 const next=keys(newTrust),old=keys(oldTrust);
 for(const [name,v] of next){
  if(old.has(name)||retiredNames.has(name)||retiredFingerprints.has(v.fp)||
     [...old.values()].some(entry=>entry.fp===v.fp))
   deny("retired witness identity or key reuse");
 }
 const message=handoverBytes(p);
 signedQuorum(message,oldReceipts,oldTrust,"outgoing");
 signedQuorum(message,newReceipts,newTrust,"incoming");
 return true;
}
class HistoricalEpochTrust{
 constructor(succession){
  if(!(succession instanceof WitnessSuccession))deny("v216 succession required");
  this.succession=succession;this.db=succession.db;this.registerId=succession.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v217_epochs(
   epoch INTEGER PRIMARY KEY CHECK(epoch>0),kind TEXT NOT NULL,
   epoch_json TEXT NOT NULL,epoch_signatures TEXT NOT NULL,
   handover_json TEXT,handover_outgoing TEXT,handover_incoming TEXT,
   trust_json TEXT NOT NULL,epoch_hash TEXT NOT NULL UNIQUE
  );`);
 }
 _base(v216Pin,v215Pin,incidentTrust){
  const v216=this.succession.state();
  if(v216.head.revision!==1)deny("v216 first handover must be verified");
  if(!object(v216Pin)||v216Pin.revision!==1||v216Pin.hash!==v216.head.hash)
   deny("v216 independent succession anchor mismatch");
  this.succession.audit(v216Pin,v215Pin,incidentTrust);
  return v216;
 }
 _replay(base){
  const rows=this.db.prepare("SELECT * FROM v217_epochs ORDER BY epoch").all();
  let active=base.trust;
  let previous=anchorGenesis(this.registerId,base.head.hash),epoch=0;
  // Include all pre-v217 outgoing witness identities/keys retired by v216.\n  const retiredIds=new Set(keys(this.succession.initialTrust).keys());\n  const retiredKeys=new Set([...keys(this.succession.initialTrust).values()].map(v=>v.fp));
  for(const record of rows){
   const p=JSON.parse(record.epoch_json),trust=JSON.parse(record.trust_json);
   if(record.epoch!==epoch+1||p.epoch!==record.epoch||
      p.registerId!==this.registerId||p.previousEpoch!==previous||
      p.v216Anchor!==base.head.hash||record.epoch_hash!==sha(epochBytes(p))||
      p.rosterDigest!==rosterDigest(trust))
    deny("historical epoch chain gap or alteration");
   if(epoch===0){
    if(record.kind!=="BASE"||rosterDigest(trust)!==rosterDigest(base.trust)||
       record.handover_json!==null||record.handover_outgoing!==null||
       record.handover_incoming!==null)
     deny("untrusted initial epoch roster");
   }else{
    if(record.kind!=="HANDOVER"||!record.handover_json)
     deny("missing signed epoch transition");
    const handover=JSON.parse(record.handover_json);
    if(handover.domain!==DOMAIN||handover.registerId!==this.registerId||
       handover.epoch!==p.epoch||handover.previousEpoch!==p.previousEpoch||
       handover.v216Anchor!==base.head.hash||
       handover.checkpointHash!==p.checkpointHash||
       handover.checkpointRevision!==p.checkpointRevision||
       handover.newRoster!==p.rosterDigest)
     deny("epoch handover/checkpoint binding mismatch");
    verifyHandover(handover,JSON.parse(record.handover_outgoing),
      JSON.parse(record.handover_incoming),active,trust,retiredIds,retiredKeys);
    for(const [name,v] of keys(active)){
     retiredIds.add(name);retiredKeys.add(v.fp);
    }
   }
   verifyEpoch(p,JSON.parse(record.epoch_signatures),trust);
   previous=record.epoch_hash;active=trust;epoch++;
  }
  return {head:Object.freeze({epoch,hash:previous}),trust:active,
    retiredIds,retiredKeys,records:rows};
 }
 candidate(newTrust,v216Pin,v215Pin,incidentTrust){
  const base=this._base(v216Pin,v215Pin,incidentTrust);
  const state=this._replay(base);
  if(!object(v215Pin)||v215Pin.revision<1)deny("missing checkpoint pin");
  const next=state.head.epoch+1;
  const p={domain:DOMAIN,registerId:this.registerId,epoch:next,
   previousEpoch:state.head.hash,v216Anchor:v216Pin.hash,
   checkpointRevision:v215Pin.revision,checkpointHash:v215Pin.hash,
   rosterDigest:rosterDigest(newTrust),authorization:"DENY"};
  if(next===1){
   if(p.rosterDigest!==rosterDigest(base.trust))
    deny("base epoch must be bound to v216 incoming roster");
   return Object.freeze({epoch:Object.freeze(p),handover:null});
  }
  const h={domain:DOMAIN,registerId:this.registerId,epoch:next,
   previousEpoch:state.head.hash,v216Anchor:v216Pin.hash,
   checkpointRevision:v215Pin.revision,checkpointHash:v215Pin.hash,
   oldRoster:rosterDigest(state.trust),newRoster:p.rosterDigest,
   authorization:"DENY"};
  return Object.freeze({epoch:Object.freeze(p),handover:Object.freeze(h)});
 }
 append(candidate,epochSigs,oldSigs,newSigs,newTrust,
    externalEpochPin,v216Pin,v215Pin,incidentTrust){
  if(!object(candidate)||!object(candidate.epoch))deny("missing epoch candidate");
  const base=this._base(v216Pin,v215Pin,incidentTrust);
  const current=this._replay(base);
  if(!object(externalEpochPin)||externalEpochPin.epoch!==current.head.epoch||
     externalEpochPin.hash!==current.head.hash)
   deny("independent epoch predecessor mismatch");
  const expected=this.candidate(newTrust,v216Pin,v215Pin,incidentTrust);
  if(JSON.stringify(expected)!==JSON.stringify(candidate))
   deny("stale epoch transition or checkpoint pin");
  if(candidate.handover){
   verifyHandover(candidate.handover,oldSigs,newSigs,current.trust,newTrust,
    current.retiredIds,current.retiredKeys);
  }else if(oldSigs!==null||newSigs!==null)
   deny("base epoch must not contain a handover");
  verifyEpoch(candidate.epoch,epochSigs,newTrust);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this._replay(base);
   if(fresh.head.hash!==externalEpochPin.hash||
      fresh.head.epoch!==externalEpochPin.epoch)
    deny("concurrent epoch transition changed predecessor");
   const p=candidate.epoch,hash=sha(epochBytes(p));
   this.db.prepare("INSERT INTO v217_epochs VALUES(?,?,?,?,?,?,?,?,?)")
    .run(p.epoch,candidate.handover?"HANDOVER":"BASE",
      JSON.stringify(p),JSON.stringify(epochSigs),
      candidate.handover?JSON.stringify(candidate.handover):null,
      candidate.handover?JSON.stringify(oldSigs):null,
      candidate.handover?JSON.stringify(newSigs):null,
      JSON.stringify(newTrust),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"HISTORICAL_EPOCH_ATTESTATION_ARCHIVED_ONLY",
     epoch:p.epoch,hash,authorization:"DENY"});
  }catch(err){this.db.exec("ROLLBACK");throw err;}
 }
 audit(externalEpochPin,v216Pin,v215Pin,incidentTrust){
  const base=this._base(v216Pin,v215Pin,incidentTrust);
  const state=this._replay(base);
  if(!object(externalEpochPin)||externalEpochPin.epoch!==state.head.epoch||
     externalEpochPin.hash!==state.head.hash)
   deny("externally pinned epoch history rollback or replacement");
  // Every recorded epoch explicitly commits to one externally pinned incident checkpoint.
  for(const row of state.records){
   const p=JSON.parse(row.epoch_json);
   if(p.checkpointHash!==v215Pin.hash||p.checkpointRevision!==v215Pin.revision)
    deny("historical epoch is not bound to pinned incident checkpoint");
  }
  return Object.freeze({verdict:"PINNED_PER_EPOCH_WITNESS_HISTORY_ONLY",
    epochs:state.head.epoch,authorization:"DENY"});
 }
}
module.exports={DOMAIN,anchorGenesis,epochBytes,handoverBytes,verifyEpoch,verifyHandover,HistoricalEpochTrust};
