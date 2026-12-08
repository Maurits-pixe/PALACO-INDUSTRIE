"use strict";
// v222: two-key recovery checkpoints with historical quarantine continuity.
// Signatures attest a verified LOCAL evidence state, never external custody.
const {createHash,verify}=require("node:crypto");
const {DurableReceiptRecovery}=require("./v221-durable-receipt-recovery");
const {keys}=require("./v216-witness-succession");
const {verifyReceipt,eventHash:receiptEventHash,genesis:receiptGenesis}=
 require("./v219-independent-epoch-publications");
const DOMAIN="PALACO-INDUSTRIE/v222/independent-recovery-checkpoint/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid recovery register ID");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid checkpoint digest");return v;}
function index(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid checkpoint index");return v;}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function encoded(v){return Buffer.from(JSON.stringify(v),"utf8");}
const NO_QUARANTINE=sha(encoded([DOMAIN,"NO_RECOVERY_QUARANTINE"]));
function quarantineHash(row){return row?sha(encoded([DOMAIN,"QUARANTINE",
 row.reason,row.challenge,row.local_packet_json,row.remote_packet_json,
 row.remote_proof_json,row.remote_signature])):NO_QUARANTINE;}
function genesis(registerId){return sha(encoded([DOMAIN,"GENESIS",id(registerId)]));}
function bytes(cp){
 if(!obj(cp)||cp.domain!==DOMAIN||cp.authorization!=="DENY")
  deny("incorrect recovery checkpoint domain or authorization");
 return encoded([DOMAIN,"RECOVERY_CHECKPOINT",id(cp.registerId),index(cp.revision),
  hex(cp.previousCheckpoint),index(cp.recoverySequence),hex(cp.recoveryHash),
  index(cp.publicationSequence),hex(cp.publicationHash),hex(cp.quarantineHash),
  hex(cp.v218Hash),hex(cp.signerRoster),"DENY"]);
}
function rosterDigest(trust){
 const list=[...keys(trust)].map(([name,value])=>[name,value.fp])
  .sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return sha(encoded([DOMAIN,"CHECKPOINT_ROSTER",list]));
}
function verifyQuorum(cp,receipts,trust){
 const roster=keys(trust);
 if(cp.signerRoster!==rosterDigest(trust))deny("recovery signer roster mismatch");
 if(!Array.isArray(receipts)||receipts.length<2||receipts.length>roster.size)
  deny("two separate recovery checkpoint signatures required");
 const seen=new Set(),message=bytes(cp);
 for(const receipt of receipts){
  if(!obj(receipt)||typeof receipt.witnessId!=="string"||
     !roster.has(receipt.witnessId)||seen.has(receipt.witnessId))
   deny("duplicate or untrusted recovery checkpoint signer");
  seen.add(receipt.witnessId);
  if(typeof receipt.signature!=="string"||
     !/^[A-Za-z0-9+/]{86}==$/.test(receipt.signature))
   deny("invalid recovery checkpoint signature encoding");
  const sig=Buffer.from(receipt.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==receipt.signature||
     !verify(null,message,roster.get(receipt.witnessId).key,sig))
   deny("recovery checkpoint signature mismatch");
 }
 return seen.size;
}
class IndependentRecoveryCheckpoints{
 constructor(recovery){
  if(!(recovery instanceof DurableReceiptRecovery))deny("v221 recovery evidence required");
  this.recovery=recovery;this.db=recovery.db;this.registerId=recovery.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v222_checkpoints(
    revision INTEGER PRIMARY KEY CHECK(revision>0),
    checkpoint_json TEXT NOT NULL,
    signatures_json TEXT NOT NULL,
    checkpoint_hash TEXT NOT NULL UNIQUE
  );`);
 }
 head(){
  const row=this.db.prepare("SELECT revision,checkpoint_hash FROM v222_checkpoints ORDER BY revision DESC LIMIT 1").get();
  return Object.freeze({revision:row?.revision??0,
   hash:row?.checkpoint_hash??genesis(this.registerId)});
 }
 _keySeparation(checkpointTrust,receiptTrust){
  const witnesses=keys(checkpointTrust);
  const disallowed=new Set([...keys(receiptTrust).values()].map(x=>x.fp));
  const epoch=this.recovery.registry.issuer.epochs;
  for(const entry of keys(epoch.succession.initialTrust).values())disallowed.add(entry.fp);
  for(const row of this.db.prepare("SELECT trust_json FROM v217_epochs").all()){
   for(const entry of keys(JSON.parse(row.trust_json)).values())disallowed.add(entry.fp);
  }
  for(const entry of witnesses.values()){
   if(disallowed.has(entry.fp))
    deny("recovery checkpoint witness reuses publication or historical checkpoint key");
  }
 }
 _publicationAt(sequence,pins,receiptTrust){
  index(sequence);
  let previous=receiptGenesis(this.registerId,pins.v215.hash);
  const rows=this.db.prepare("SELECT * FROM v219_events WHERE sequence<=? ORDER BY sequence").all(sequence);
  if(rows.length!==sequence)deny("missing published receipt history");
  for(let i=0;i<rows.length;i++){
   const row=rows[i],packet=JSON.parse(row.packet_json);
   verifyReceipt(packet,receiptTrust);
   if(row.sequence!==i+1||row.previous_hash!==previous||
      row.event_hash!==receiptEventHash(this.registerId,row.sequence,previous,row.kind,packet))
    deny("historic signed publication chain invalid");
   previous=row.event_hash;
  }
  return previous;
 }
 _recoveryAt(sequence){
  index(sequence);
  if(sequence===0)return this.recovery.head().sequence===0?
   this.recovery.head().hash:require("./v221-durable-receipt-recovery").genesis(this.registerId);
  const row=this.db.prepare("SELECT recovery_hash FROM v221_recoveries WHERE sequence=?").get(sequence);
  if(!row)deny("missing historic recovery proof");
  return row.recovery_hash;
 }
 _snapshot(receiptTrust,pins){
  this.recovery.audit(this.recovery.head(),receiptTrust,pins);
  const r=this.recovery.head(),publication=this.recovery.registry.head(pins);
  if(this._publicationAt(publication.sequence,pins,receiptTrust)!==publication.hash)
   deny("local signed publication head mismatch");
  const quarantine=this.db.prepare("SELECT * FROM v221_quarantine WHERE singleton=1").get();
  if(quarantine){
   const original=this.db.prepare("SELECT * FROM v219_events WHERE packet_json=?")
      .get(quarantine.local_packet_json);
   if(!original||original.event_hash!==receiptEventHash(this.registerId,
      original.sequence,original.previous_hash,original.kind,
      JSON.parse(original.packet_json)))
    deny("quarantine original receipt lacks authenticated publication history");
  }
  return {r,publication,quarantine:quarantineHash(quarantine)};
 }
 candidate(externalPrevious,checkpointTrust,receiptTrust,pins){
  this._keySeparation(checkpointTrust,receiptTrust);
  const snapshot=this._snapshot(receiptTrust,pins),prior=this.head();
  if(snapshot.r.sequence===0&&snapshot.quarantine===NO_QUARANTINE)
   deny("no recovered signed evidence to checkpoint");
  if(!obj(externalPrevious)||externalPrevious.revision!==prior.revision||
     externalPrevious.hash!==prior.hash)
   deny("independently pinned recovery checkpoint predecessor mismatch");
  const last=this.db.prepare("SELECT checkpoint_json FROM v222_checkpoints ORDER BY revision DESC LIMIT 1").get();
  if(last){
   const old=JSON.parse(last.checkpoint_json);
   if(old.recoverySequence===snapshot.r.sequence&&
      old.recoveryHash===snapshot.r.hash&&
      old.publicationSequence===snapshot.publication.sequence&&
      old.publicationHash===snapshot.publication.hash&&
      old.quarantineHash===snapshot.quarantine)
    deny("repeated checkpoint for unchanged recovery evidence");
  }
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   revision:prior.revision+1,previousCheckpoint:prior.hash,
   recoverySequence:snapshot.r.sequence,recoveryHash:snapshot.r.hash,
   publicationSequence:snapshot.publication.sequence,publicationHash:snapshot.publication.hash,
   quarantineHash:snapshot.quarantine,v218Hash:pins.v218.hash,
   signerRoster:rosterDigest(checkpointTrust),authorization:"DENY"});
 }
 append(cp,receipts,externalPrevious,checkpointTrust,receiptTrust,pins){
  this._keySeparation(checkpointTrust,receiptTrust);
  const witnesses=verifyQuorum(cp,receipts,checkpointTrust);
  const expected=this.candidate(externalPrevious,checkpointTrust,receiptTrust,pins);
  if(JSON.stringify(expected)!==JSON.stringify(cp))
   deny("stale recovery checkpoint or wrong signed evidence binding");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const fresh=this.head();
   const snapshot=this._snapshot(receiptTrust,pins);
   if(fresh.hash!==externalPrevious.hash||fresh.revision!==externalPrevious.revision||
      snapshot.r.hash!==cp.recoveryHash||
      snapshot.publication.hash!==cp.publicationHash||
      snapshot.quarantine!==cp.quarantineHash)
    deny("concurrent recovery checkpoint history changed");
   const hash=sha(bytes(cp));
   this.db.prepare("INSERT INTO v222_checkpoints VALUES(?,?,?,?)")
    .run(cp.revision,JSON.stringify(cp),JSON.stringify(receipts),hash);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INDEPENDENT_RECOVERY_CHECKPOINT_ARCHIVED_ONLY",
    revision:cp.revision,hash,witnesses,authorization:"DENY"});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externalHead,checkpointTrust,receiptTrust,pins){
  this._keySeparation(checkpointTrust,receiptTrust);
  const snapshot=this._snapshot(receiptTrust,pins);
  const rows=this.db.prepare("SELECT * FROM v222_checkpoints ORDER BY revision").all();
  let predecessor=genesis(this.registerId),lastRecovery=0,lastPublication=0;
  let previousState=null;
  for(let i=0;i<rows.length;i++){
   const row=rows[i],cp=JSON.parse(row.checkpoint_json);
   if(row.revision!==i+1||cp.revision!==row.revision||
     cp.registerId!==this.registerId||cp.previousCheckpoint!==predecessor||
     cp.v218Hash!==pins.v218.hash||cp.recoverySequence<lastRecovery||
     cp.publicationSequence<lastPublication||
     cp.recoverySequence>snapshot.r.sequence||
     cp.publicationSequence>snapshot.publication.sequence||
     cp.recoveryHash!==this._recoveryAt(cp.recoverySequence)||
     cp.publicationHash!==this._publicationAt(cp.publicationSequence,pins,receiptTrust)||
     row.checkpoint_hash!==sha(bytes(cp)))
    deny("historical recovery checkpoint chain altered");
   if(previousState&&
      previousState.recoveryHash===cp.recoveryHash&&
      previousState.publicationHash===cp.publicationHash&&
      previousState.quarantineHash===cp.quarantineHash)
    deny("duplicate unchanged recovery checkpoint");
   if(previousState&&previousState.quarantineHash!==NO_QUARANTINE&&
       cp.quarantineHash!==previousState.quarantineHash)
    deny("historical recovery quarantine was replaced");
   if(cp.quarantineHash!==NO_QUARANTINE&&cp.quarantineHash!==snapshot.quarantine)
    deny("signed quarantine evidence no longer exists");
   verifyQuorum(cp,JSON.parse(row.signatures_json),checkpointTrust);
   predecessor=row.checkpoint_hash;
   previousState=cp;lastRecovery=cp.recoverySequence;lastPublication=cp.publicationSequence;
  }
  if(!obj(externalHead)||externalHead.revision!==rows.length||
     externalHead.hash!==predecessor)
   deny("externally pinned recovery checkpoint rollback or replacement");
  if(rows.length){
   const last=previousState;
   if(last.recoveryHash!==snapshot.r.hash||
      last.publicationHash!==snapshot.publication.hash||
      last.quarantineHash!==snapshot.quarantine)
    deny("latest signed recovery checkpoint does not cover current evidence");
  }
  return Object.freeze({verdict:"SIGNED_HISTORICAL_RECOVERY_CHECKPOINTS_VERIFIED_ONLY",
   checkpoints:rows.length,quarantined:snapshot.quarantine!==NO_QUARANTINE,
   authorization:"DENY"});
 }
}
module.exports={DOMAIN,NO_QUARANTINE,quarantineHash,genesis,bytes,rosterDigest,
 verifyQuorum,IndependentRecoveryCheckpoints};
