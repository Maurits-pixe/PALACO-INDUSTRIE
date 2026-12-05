"use strict";
// v208: append-only-by-API adjudication archive with independently signed head.
// Signed checkpoints must be supplied by an outside witness; never self-issued.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {RecoveryBroker}=require("./v206-broker-recovery");
const {auditReview,reviewBytes,verifyReview}=require("./v207-recovery-adjudication");
const DOMAIN="PALACO-INDUSTRIE/v208/review-archive-head/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function integer(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function sha(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function genesis(registerId){return sha([DOMAIN,"GENESIS",id(registerId)]);}
function link(registerId,sequence,previous,requestId,reviewDigest,receiptDigest){
 return sha([DOMAIN,"ENTRY",id(registerId),integer(sequence),digest(previous),
  id(requestId),digest(reviewDigest),digest(receiptDigest)]);
}
function headBytes(head){
 if(!obj(head)||head.domain!==DOMAIN)deny("invalid archive checkpoint domain");
 return Buffer.from(JSON.stringify([DOMAIN,"HEAD",id(head.registerId),
  integer(head.sequence),digest(head.digest)]),"utf8");
}
function verifyHead(head,signatures,trust){
 const bytes=headBytes(head);
 if(!obj(trust)||!Array.isArray(trust.witnesses)||trust.witnesses.length<2||
    trust.witnesses.length>32||!Array.isArray(signatures)||signatures.length<2||
    signatures.length>trust.witnesses.length)deny("two independent archive witnesses required");
 const keys=new Map(),fps=new Set(),used=new Set();
 for(const w of trust.witnesses){
  if(!obj(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
   deny("invalid witness trust record");
  const name=id(w.id);
  if(keys.has(name))deny("duplicate archive witness identity");
  let key;
  try{key=createPublicKey(w.publicKeyPem);}catch{deny("malformed archive witness key");}
  if(key.asymmetricKeyType!=="ed25519")deny("archive witness algorithm mismatch");
  const fp=createHash("sha256").update(key.export({format:"der",type:"spki"})).digest("hex");
  if(fps.has(fp))deny("archive witnesses share key material");
  fps.add(fp);keys.set(name,key);
 }
 for(const item of signatures){
  if(!obj(item))deny("invalid archive witness receipt");
  const name=id(item.witnessId);
  if(used.has(name)||!keys.has(name))deny("duplicate or unknown archive witness");
  used.add(name);
  if(typeof item.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(item.signature))
   deny("invalid archive witness signature");
  const sig=Buffer.from(item.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==item.signature||
     !verify(null,bytes,keys.get(name),sig))deny("archive witness signature mismatch");
 }
 return Object.freeze({verdict:"INDEPENDENT_ARCHIVE_HEAD_ONLY",authorization:"DENY"});
}
class ReviewArchive{
 constructor(broker,registerId){
  if(!(broker instanceof RecoveryBroker))deny("invalid recovery broker");
  this.broker=broker;this.db=broker.db;this.registerId=id(registerId);
  this.db.exec(`CREATE TABLE IF NOT EXISTS v208_archive(
   sequence INTEGER PRIMARY KEY CHECK(sequence>0),
   request_id TEXT NOT NULL UNIQUE,
   predecessor TEXT NOT NULL,review_digest TEXT NOT NULL,
   receipt_digest TEXT NOT NULL,head TEXT NOT NULL UNIQUE
  );`);
 }
 head(){
  const last=this.db.prepare("SELECT sequence,head FROM v208_archive ORDER BY sequence DESC LIMIT 1").get();
  return Object.freeze({domain:DOMAIN,registerId:this.registerId,
   sequence:last?.sequence??0,digest:last?.head??genesis(this.registerId)});
 }
 append(requestId,reviewerTrust,externalReviewPin,expectedPreviousHead){
  id(requestId);digest(externalReviewPin);digest(expectedPreviousHead);
  auditReview(this.broker,requestId,reviewerTrust,externalReviewPin);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const previous=this.head();
   if(previous.digest!==expectedPreviousHead)deny("stale external predecessor archive head");
   const row=this.db.prepare("SELECT * FROM v207_adjudications WHERE request_id=?").get(requestId);
   if(!row||row.review_digest!==externalReviewPin)deny("missing pinned review");
   const review=JSON.parse(row.review_json),receipts=JSON.parse(row.reviewer_receipts_json);
   verifyReview(review,receipts,reviewerTrust);
   const receiptHash=sha(receipts);
   const seq=previous.sequence+1;
   const head=link(this.registerId,seq,previous.digest,requestId,row.review_digest,receiptHash);
   this.db.prepare("INSERT INTO v208_archive VALUES(?,?,?,?,?,?)")
    .run(seq,requestId,previous.digest,row.review_digest,receiptHash,head);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"LOCAL_ARCHIVE_APPEND_ONLY",sequence:seq,digest:head,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead,signatures,headTrust,reviewerTrust){
  if(!obj(externalHead)||externalHead.registerId!==this.registerId)
   deny("wrong external archive identity");
  const rows=this.db.prepare("SELECT * FROM v208_archive ORDER BY sequence").all();
  let predecessor=genesis(this.registerId);
  for(let i=0;i<rows.length;i++){
   const r=rows[i];
   if(r.sequence!==i+1||r.predecessor!==predecessor)
    deny("archive succession gap or fork");
   const review=this.db.prepare("SELECT * FROM v207_adjudications WHERE request_id=?")
    .get(r.request_id);
   if(!review||review.review_digest!==r.review_digest)deny("archived review missing or replaced");
   const parsed=JSON.parse(review.review_json),receipts=JSON.parse(review.reviewer_receipts_json);
   if(createHash("sha256").update(reviewBytes(parsed)).digest("hex")!==r.review_digest||
      sha(receipts)!==r.receipt_digest)deny("archived review bytes mutated");
   verifyReview(parsed,receipts,reviewerTrust);
   const recomputed=link(this.registerId,r.sequence,r.predecessor,r.request_id,r.review_digest,r.receipt_digest);
   if(recomputed!==r.head)deny("archive link hash mismatch");
   predecessor=recomputed;
  }
  if(integer(externalHead.sequence)!==rows.length||digest(externalHead.digest)!==predecessor)
   deny("external latest archive anchor mismatch");
  verifyHead({...externalHead,domain:DOMAIN},signatures,headTrust);
  return Object.freeze({verdict:"INDEPENDENTLY_ANCHORED_REVIEW_ARCHIVE_ONLY",
   entries:rows.length,digest:predecessor,authorization:"DENY"});
 }
}
module.exports={DOMAIN,genesis,link,headBytes,verifyHead,ReviewArchive};
