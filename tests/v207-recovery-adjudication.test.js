"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {DOMAIN:REQUEST_DOMAIN,requestBytes}=require("../security/v205-signed-ipc-broker");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {reviewBytes,verifyReview,prepareReview,recordReview,auditReview}=
 require("../security/v207-recovery-adjudication");
let index=0;
function setup(t,operation="inspect"){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),brokerKeys=generateKeyPairSync("ed25519");
 const brokerKey=brokerKeys.publicKey.export({format:"pem",type:"spki"}).toString();
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:brokerKeys.privateKey.export({format:"pem",type:"pkcs8"}).toString()};
 const broker=new RecoveryBroker(config);t.after(()=>broker.close());
 const body={history:q.history,trust:q.trust,pin:q.pin};
 if(operation==="consume")body.args=q.args;
 const request={domain:REQUEST_DOMAIN,requestId:"review-"+(++index),operation,body};
 const packet={request,signature:sign(null,requestBytes(request),caller.privateKey).toString("base64")};
 const staged=broker.stage(packet);
 const challenge="challenge-v207";
 const signedOutcome=broker.response(staged.requestId,challenge);
 const expected={requestId:staged.requestId,requestHash:staged.requestHash,challenge};
 const reviewers=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const reviewerTrust={reviewers:reviewers.map((k,i)=>({id:"R"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const signReview=(review,indices=[0,1])=>indices.map(i=>({reviewerId:"R"+i,
  signature:sign(null,reviewBytes(review),reviewers[i].privateKey).toString("base64")}));
 const prepare=()=>prepareReview(broker,signedOutcome,expected,brokerKey,q.history,q.trust,q.pin);
 const record=(review,receipts)=>recordReview(broker,review,receipts,reviewerTrust,
  signedOutcome,expected,brokerKey,q.history,q.trust,q.pin);
 return {q,broker,brokerKey,expected,signedOutcome,reviewers,reviewerTrust,
  signReview,prepare,record,staged,config};
}
test("v207 produces observed-state-only review for INDETERMINATE recovery",t=>{
 const x=setup(t),review=x.prepare();
 assert.equal(review.verdict,"INDETERMINATE_OBSERVED_STATE_ONLY");
 assert.equal(review.authorization,"DENY");
 assert.equal(review.barrierStatus,"READY");
});
test("v207 two independently signed reviewers verify evidence only",t=>{
 const x=setup(t),review=x.prepare();
 const r=verifyReview(review,x.signReview(review),x.reviewerTrust);
 assert.equal(r.reviewers,2);assert.equal(r.authorization,"DENY");
});
test("v207 stores independent signed review durably and audits pinned digest",t=>{
 const x=setup(t),review=x.prepare();
 assert.equal(x.record(review,x.signReview(review)).authorization,"DENY");
 const row=x.broker.db.prepare("SELECT review_digest FROM v207_adjudications").get();
 assert.equal(auditReview(x.broker,review.requestId,x.reviewerTrust,row.review_digest).authorization,"DENY");
});
test("v207 identical adjudication cannot be recorded twice",t=>{
 const x=setup(t),review=x.prepare(),sigs=x.signReview(review);
 x.record(review,sigs);
 assert.throws(()=>x.record(review,sigs),/already recorded/);
});
test("v207 rejects a missing second reviewer",t=>{
 const x=setup(t),review=x.prepare();
 assert.throws(()=>x.record(review,x.signReview(review,[0])),/two independent/);
});
test("v207 rejects duplicate reviewer identities",t=>{
 const x=setup(t),review=x.prepare(),same=x.signReview(review,[0,0]);
 assert.throws(()=>x.record(review,same),/unknown or duplicate reviewer/);
});
test("v207 rejects modified observation after reviewer signatures",t=>{
 const x=setup(t),review=x.prepare(),signed=x.signReview(review);
 const changed={...review,snapshot:"0".repeat(64)};
 assert.throws(()=>x.record(changed,signed),/review does not match/);
});
test("v207 rejects swapped reviewer signature",t=>{
 const x=setup(t),review=x.prepare(),signed=x.signReview(review);
 signed[0].reviewerId="R2";
 assert.throws(()=>x.record(review,signed),/reviewer signature mismatch/);
});
test("v207 rejects reviewer key reused under two independent labels",t=>{
 const x=setup(t),review=x.prepare();
 x.reviewerTrust.reviewers[1].publicKeyPem=x.reviewerTrust.reviewers[0].publicKeyPem;
 assert.throws(()=>x.record(review,x.signReview(review)),/reviewers reuse signing key/);
});
test("v207 tampered broker status signature cannot enter recovery review",t=>{
 const x=setup(t);
 x.signedOutcome.response.status="CONFIRMED";
 assert.throws(()=>x.prepare(),/broker response authentication failed/);
});
test("v207 finalized v206 recovery is not indeterminate",t=>{
 const x=setup(t);
 x.broker.complete(x.staged.requestId,"DENIED","NO");
 const latest=x.broker.response(x.staged.requestId,x.expected.challenge);
 assert.throws(()=>prepareReview(x.broker,latest,x.expected,x.brokerKey,
  x.q.history,x.q.trust,x.q.pin),/only indeterminate/);
});
test("v207 signed but stale snapshot refuses review after direct mutation",t=>{
 const x=setup(t);
 // A privileged process can still mutate; independent signed snapshot must match reality.
 x.q.db.db.exec("DROP TRIGGER v203_nonce_update_requires_consume");
 x.q.db.consume(...x.q.args);
 assert.throws(()=>x.prepare(),/external nonce snapshot mismatch/);
});
test("v207 audit detects modified archived reviewer receipt",t=>{
 const x=setup(t),review=x.prepare();
 x.record(review,x.signReview(review));
 const row=x.broker.db.prepare("SELECT review_digest FROM v207_adjudications").get();
 x.broker.db.prepare("UPDATE v207_adjudications SET reviewer_receipts_json='[]'").run();
 assert.throws(()=>auditReview(x.broker,review.requestId,x.reviewerTrust,row.review_digest),
  /two independent/);
});
test("v207 audit refuses a substituted external evidence digest",t=>{
 const x=setup(t),review=x.prepare();
 x.record(review,x.signReview(review));
 assert.throws(()=>auditReview(x.broker,review.requestId,x.reviewerTrust,"0".repeat(64)),
  /untrusted review archive digest/);
});
test("v207 cannot claim recovery approval from signed observed-state review",t=>{
 const x=setup(t),review=x.prepare(),sigs=x.signReview(review);
 assert.throws(()=>verifyReview({...review,authorization:"ALLOW"},sigs,x.reviewerTrust),
  /fail-closed review domain/);
});
