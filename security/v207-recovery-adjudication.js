"use strict";
// PALACO INDUSTRIE v207 — independent recovery adjudication is evidence only.
// A reviewer cannot re-execute, finalize v206, or authorize P.P. issuance.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {RecoveryBroker,verifyResponse}=require("./v206-broker-recovery");
const {verifySnapshotHistory}=require("./v201-nonce-snapshot-succession");
const DOMAIN="PALACO-INDUSTRIE/v207/independent-recovery-adjudication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function sig(s){
 if(typeof s!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s))deny("invalid reviewer signature");
 const b=Buffer.from(s,"base64");
 if(b.length!==64||b.toString("base64")!==s)deny("noncanonical reviewer signature");
 return b;
}
function reviewBytes(review){
 if(!obj(review)||review.domain!==DOMAIN||review.authorization!=="DENY"||
    review.verdict!=="INDETERMINATE_OBSERVED_STATE_ONLY")
   deny("invalid fail-closed review domain/verdict");
 return Buffer.from(JSON.stringify([DOMAIN,"ADJUDICATION",
  id(review.requestId),digest(review.requestHash),id(review.challenge),
  digest(review.snapshot),digest(review.snapshotHead),
  id(review.registerId),review.barrierStatus==="READY"?"READY":
   review.barrierStatus==="PENDING"?"PENDING":deny("invalid barrier status"),
  review.verdict,"DENY"]),"utf8");
}
function verifyReview(review,signatures,reviewerTrust){
 const bytes=reviewBytes(review);
 if(!obj(reviewerTrust)||!Array.isArray(reviewerTrust.reviewers)||
    reviewerTrust.reviewers.length<2||reviewerTrust.reviewers.length>32||
    !Array.isArray(signatures)||signatures.length<2||signatures.length>32)
   deny("two independent reviewer attestations required");
 const keys=new Map(),fingerprints=new Set();
 for(const r of reviewerTrust.reviewers){
  if(!obj(r)||typeof r.publicKeyPem!=="string"||r.publicKeyPem.length>4096)
   deny("malformed external reviewer key");
  const name=id(r.id);
  if(keys.has(name))deny("duplicate external reviewer identity");
  let key;
  try{key=createPublicKey(r.publicKeyPem);}catch{deny("malformed external reviewer key");}
  if(key.asymmetricKeyType!=="ed25519")deny("reviewer key algorithm mismatch");
  const fp=sha(key.export({format:"der",type:"spki"}));
  if(fingerprints.has(fp))deny("reviewers reuse signing key");
  fingerprints.add(fp);keys.set(name,key);
 }
 const seen=new Set();
 for(const r of signatures){
  if(!obj(r))deny("malformed reviewer receipt");
  const name=id(r.reviewerId),key=keys.get(name);
  if(!key||seen.has(name))deny("unknown or duplicate reviewer");
  seen.add(name);
  if(!verify(null,bytes,key,sig(r.signature)))
    deny("reviewer signature mismatch");
 }
 return Object.freeze({verdict:"INDEPENDENT_RECOVERY_ADJUDICATION_ONLY",
  reviewers:seen.size,authorization:"DENY"});
}
function prepareReview(broker,signedOutcome,expected,brokerKey,history,witnessTrust,pin){
 if(!(broker instanceof RecoveryBroker)||!obj(expected))deny("invalid recovery review context");
 const verified=verifyResponse(signedOutcome,expected,brokerKey);
 if(verified.status!=="INDETERMINATE")deny("only indeterminate outcomes require adjudication");
 const row=broker.db.prepare("SELECT * FROM v206_recovery WHERE request_id=?")
  .get(verified.requestId);
 if(!row||row.status!=="STARTED"||row.request_hash!==expected.requestHash)
  deny("durable recovery state does not match signed outcome");
 const chain=verifySnapshotHistory(history,witnessTrust,pin);
 if(chain.registerId!==broker.core.gate.registerId||!chain.latestSnapshot)
  deny("signed snapshot registry not acceptable");
 // This v200 audit checks exact complete receipt state; the signed snapshot
 // must correspond to current durable reality, not only the old v202 baseline.
 broker.core.registry.audit(chain.latestSnapshot);
 const barrier=broker.core.gate.state();
 if(!barrier||!["READY","PENDING"].includes(barrier.status))
  deny("missing durable publication barrier");
 if(barrier.status==="READY"&&(barrier.snapshot!==chain.latestSnapshot||
    barrier.anchor!==chain.digest||barrier.sequence!==chain.sequence))
  deny("ready barrier is not reconciled to signed state");
 const review={domain:DOMAIN,requestId:verified.requestId,
  requestHash:digest(expected.requestHash),challenge:id(expected.challenge),
  snapshot:chain.latestSnapshot,snapshotHead:chain.digest,registerId:chain.registerId,
  barrierStatus:barrier.status,verdict:"INDETERMINATE_OBSERVED_STATE_ONLY",
  authorization:"DENY"};
 return Object.freeze(review);
}
function recordReview(broker,review,signatures,reviewerTrust,
 signedOutcome,expected,brokerKey,history,witnessTrust,pin){
 const current=prepareReview(broker,signedOutcome,expected,brokerKey,history,witnessTrust,pin);
 if(JSON.stringify(review)!==JSON.stringify(current))
  deny("review does not match current authenticated evidence");
 verifyReview(review,signatures,reviewerTrust);
 const db=broker.db;
 db.exec(`CREATE TABLE IF NOT EXISTS v207_adjudications(
   request_id TEXT PRIMARY KEY,review_digest TEXT NOT NULL,
   snapshot TEXT NOT NULL,head TEXT NOT NULL,review_json TEXT NOT NULL,
   reviewer_receipts_json TEXT NOT NULL
  );`);
 db.exec("BEGIN IMMEDIATE");
 try{
  const fresh=db.prepare("SELECT * FROM v206_recovery WHERE request_id=?")
   .get(review.requestId);
  if(!fresh||fresh.status!=="STARTED"||fresh.request_hash!==review.requestHash||
     broker.core.registry.snapshot()!==review.snapshot)
   deny("concurrent recovery or nonce state mutation");
  if(db.prepare("SELECT 1 FROM v207_adjudications WHERE request_id=?")
    .get(review.requestId))deny("recovery adjudication already recorded");
  db.prepare("INSERT INTO v207_adjudications VALUES(?,?,?,?,?,?)").run(
   review.requestId,sha(reviewBytes(review)),review.snapshot,review.snapshotHead,
   JSON.stringify(review),JSON.stringify(signatures));
  db.exec("COMMIT");
  return Object.freeze({verdict:"DURABLE_INDETERMINATE_ADJUDICATION_ONLY",
   requestId:review.requestId,authorization:"DENY"});
 }catch(e){db.exec("ROLLBACK");throw e;}
}
function auditReview(broker,requestId,reviewerTrust,pinnedDigest){
 if(!(broker instanceof RecoveryBroker))deny("invalid review broker");
 const row=broker.db.prepare("SELECT * FROM v207_adjudications WHERE request_id=?")
  .get(id(requestId));
 if(!row)deny("missing adjudication");
 const review=JSON.parse(row.review_json),signatures=JSON.parse(row.reviewer_receipts_json);
 if(sha(reviewBytes(review))!==digest(row.review_digest)||
    digest(pinnedDigest)!==row.review_digest||row.snapshot!==review.snapshot||
    row.head!==review.snapshotHead)deny("untrusted review archive digest");
 verifyReview(review,signatures,reviewerTrust);
 return Object.freeze({verdict:"INDEPENDENT_ARCHIVED_ADJUDICATION_ONLY",
  requestId,authorization:"DENY"});
}
module.exports={DOMAIN,reviewBytes,verifyReview,prepareReview,recordReview,auditReview};
