"use strict";
// v209 — offline intake of independently signed publication receipts and
// persistent split-view quarantine. This does NOT publish to external services.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {ReviewArchive,verifyHead}=require("./v208-adjudication-archive");
const DOMAIN="PALACO-INDUSTRIE/v209/witness-publication-and-split-view/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(s){if(typeof s!=="string"||!ID.test(s))deny("invalid identity");return s;}
function hex(s){if(typeof s!=="string"||!HEX.test(s))deny("invalid digest");return s;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function seq(n){if(!Number.isSafeInteger(n)||n<0)deny("invalid sequence");return n;}
function receiptBytes(r){
 if(!obj(r)||r.domain!==DOMAIN)deny("invalid publication domain");
 return Buffer.from(JSON.stringify([DOMAIN,"WITNESS_PUBLICATION",
  id(r.registerId),id(r.witnessId),seq(r.sequence),hex(r.digest),
  id(r.publicationId)]),"utf8");
}
function fingerprint(r){return createHash("sha256").update(receiptBytes(r)).digest("hex");}
function witnessKeys(trust){
 if(!obj(trust)||!Array.isArray(trust.witnesses)||trust.witnesses.length<2||
   trust.witnesses.length>32)deny("invalid independent witness trust policy");
 const map=new Map(),fingerprints=new Set();
 for(const w of trust.witnesses){
  if(!obj(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
   deny("invalid witness public key");
  const name=id(w.id);
  if(map.has(name))deny("duplicate witness identity");
  let key;
  try{key=createPublicKey(w.publicKeyPem);}catch{deny("invalid witness public key");}
  if(key.asymmetricKeyType!=="ed25519")deny("witness must be Ed25519");
  const fp=createHash("sha256").update(key.export({format:"der",type:"spki"})).digest("hex");
  if(fingerprints.has(fp))deny("reused witness public key");
  fingerprints.add(fp);map.set(name,key);
 }
 return map;
}
function verifyReceipt(packet,trust){
 if(!obj(packet)||!obj(packet.receipt))deny("invalid signed publication");
 const r=packet.receipt,key=witnessKeys(trust).get(id(r.witnessId));
 if(!key)deny("untrusted publication witness");
 const bytes=receiptBytes(r);
 if(typeof packet.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(packet.signature))
  deny("invalid publication signature encoding");
 const signature=Buffer.from(packet.signature,"base64");
 if(signature.length!==64||signature.toString("base64")!==packet.signature||
    !verify(null,bytes,key,signature))deny("publication signature mismatch");
 return Object.freeze({registerId:r.registerId,witnessId:r.witnessId,sequence:r.sequence,
  digest:r.digest,publicationId:r.publicationId,receiptDigest:fingerprint(r),authorization:"DENY"});
}
class WitnessPublicationRegistry{
 constructor(archive){
  if(!(archive instanceof ReviewArchive))deny("invalid v208 review archive");
  this.archive=archive;this.db=archive.db;this.registerId=archive.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v209_publications(
    publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
    sequence INTEGER NOT NULL,digest TEXT NOT NULL,
    receipt_digest TEXT NOT NULL,receipt_json TEXT NOT NULL,signature TEXT NOT NULL,
    UNIQUE(witness_id,sequence,digest)
   );
   CREATE TABLE IF NOT EXISTS v209_conflicts(
    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
    reason TEXT NOT NULL,old_receipt TEXT NOT NULL,new_receipt TEXT NOT NULL
   );`);
 }
 state(){
  const issue=this.db.prepare("SELECT reason,old_receipt,new_receipt FROM v209_conflicts WHERE singleton=1").get();
  const publications=this.db.prepare("SELECT count(*) AS total FROM v209_publications").get().total;
  return Object.freeze({status:issue?"QUARANTINED":"HOLD",reason:issue?.reason??null,
   publications,authorization:"DENY"});
 }
 receive(packet,trust){
  const r=verifyReceipt(packet,trust);
  if(r.registerId!==this.registerId)deny("publication register mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v209_conflicts WHERE singleton=1").get())
    deny("split-view quarantine persists");
   if(this.db.prepare("SELECT 1 FROM v209_publications WHERE publication_id=?").get(r.publicationId))
    deny("publication ID already used");
   const previous=this.db.prepare(`SELECT publication_id,witness_id,sequence,digest
     FROM v209_publications WHERE witness_id=? ORDER BY sequence DESC LIMIT 1`).get(r.witnessId);
   const rival=this.db.prepare(`SELECT publication_id,witness_id,sequence,digest
     FROM v209_publications WHERE sequence=? AND digest<>? LIMIT 1`).get(r.sequence,r.digest);
   let conflict=null;
   if(previous&&r.sequence<previous.sequence)conflict="WITNESS_ROLLBACK";
   else if(previous&&r.sequence===previous.sequence&&r.digest!==previous.digest)
    conflict="WITNESS_EQUIVOCATION";
   else if(rival)conflict="SPLIT_VIEW_SAME_SEQUENCE";
   if(previous&&r.sequence===previous.sequence&&r.digest===previous.digest)
    deny("duplicate witness publication");
   if(conflict){
    const old=rival??previous;
    this.db.prepare("INSERT INTO v209_conflicts VALUES(1,?,?,?)")
     .run(conflict,JSON.stringify(old),JSON.stringify(r));
    this.db.exec("COMMIT");
    return Object.freeze({verdict:"SIGNED_SPLIT_VIEW_QUARANTINED",reason:conflict,
     authorization:"DENY"});
   }
   this.db.prepare("INSERT INTO v209_publications VALUES(?,?,?,?,?,?,?)")
    .run(r.publicationId,r.witnessId,r.sequence,r.digest,r.receiptDigest,
      JSON.stringify(packet.receipt),packet.signature);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"WITNESS_RECEIPT_RECORDED_ONLY",
    publications:this.state().publications,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 reconcile(head,headSignatures,headTrust,reviewerTrust,receiptTrust){
  if(this.state().status==="QUARANTINED")deny("split-view quarantine persists");
  // Strong v208 replay, independent reviewer signatures and double witness head.
  const audited=this.archive.audit(head,headSignatures,headTrust,reviewerTrust);
  const receipts=this.db.prepare("SELECT * FROM v209_publications ORDER BY witness_id,sequence").all();
  const matching=new Set(),latest=new Map(),seen=new Set();
  for(const row of receipts){
   const packet={receipt:JSON.parse(row.receipt_json),signature:row.signature};
   const verified=verifyReceipt(packet,receiptTrust);
   if(row.publication_id!==verified.publicationId||row.witness_id!==verified.witnessId||
      row.sequence!==verified.sequence||row.digest!==verified.digest||
      row.receipt_digest!==verified.receiptDigest)
    deny("persisted publication evidence mutated");
   if(seen.has(row.publication_id))deny("publication replay in durable register");
   seen.add(row.publication_id);
   const old=latest.get(row.witness_id);
   if(old&&(row.sequence<old.sequence||
      (row.sequence===old.sequence&&row.digest!==old.digest)))
    deny("persisted witness rollback or equivocation");
   latest.set(row.witness_id,{sequence:row.sequence,digest:row.digest});
  }
  for(const [w,r] of latest){
   if(r.sequence===head.sequence&&r.digest===head.digest)matching.add(w);
  }
  if(matching.size<2)deny("two independently published matching heads required");
  // Receipt consensus does not clear historical quarantine.
  if(this.state().status==="QUARANTINED")deny("publication quarantine changed during verification");
  return Object.freeze({verdict:"MATCHING_INDEPENDENT_PUBLICATIONS_ONLY",
   witnesses:matching.size,archiveDigest:audited.digest,authorization:"DENY"});
 }
}
module.exports={DOMAIN,receiptBytes,verifyReceipt,WitnessPublicationRegistry};
