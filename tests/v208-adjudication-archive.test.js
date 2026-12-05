"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {DOMAIN:REQUEST_DOMAIN,requestBytes}=require("../security/v205-signed-ipc-broker");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {prepareReview,recordReview,reviewBytes}=require("../security/v207-recovery-adjudication");
const {DOMAIN,genesis,headBytes,verifyHead,ReviewArchive}=require("../security/v208-adjudication-archive");
let index=0;
function setup(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),brokerKeys=generateKeyPairSync("ed25519");
 const brokerPublicKey=brokerKeys.publicKey.export({format:"pem",type:"spki"}).toString();
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:brokerKeys.privateKey.export({format:"pem",type:"pkcs8"}).toString()};
 const broker=new RecoveryBroker(config);t.after(()=>broker.close());
 const reviews=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const reviewerTrust={reviewers:reviews.map((k,i)=>({id:"R"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const witnesses=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const headTrust={witnesses:witnesses.map((k,i)=>({id:"A"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const archive=new ReviewArchive(broker,"v201-test");
 function addReview(){
  const request={domain:REQUEST_DOMAIN,requestId:"archive-"+(++index),operation:"inspect",
   body:{history:q.history,trust:q.trust,pin:q.pin}};
  const packet={request,signature:sign(null,requestBytes(request),caller.privateKey).toString("base64")};
  const started=broker.stage(packet),challenge="review-challenge";
  const signed=broker.response(started.requestId,challenge);
  const expected={requestId:started.requestId,requestHash:started.requestHash,challenge};
  const review=prepareReview(broker,signed,expected,brokerPublicKey,q.history,q.trust,q.pin);
  const receipts=[0,1].map(i=>({reviewerId:"R"+i,
   signature:sign(null,reviewBytes(review),reviews[i].privateKey).toString("base64")}));
  recordReview(broker,review,receipts,reviewerTrust,signed,expected,brokerPublicKey,
   q.history,q.trust,q.pin);
  const row=broker.db.prepare("SELECT review_digest FROM v207_adjudications WHERE request_id=?")
   .get(started.requestId);
  return {requestId:started.requestId,digest:row.review_digest};
 }
 function signHead(head,indices=[0,1]){
  const bytes=headBytes(head);
  return indices.map(i=>({witnessId:"A"+i,
   signature:sign(null,bytes,witnesses[i].privateKey).toString("base64")}));
 }
 return {q,broker,archive,reviewerTrust,headTrust,signHead,addReview};
}
test("v208 empty archive has domain separated registry genesis",t=>{
 const x=setup(t);
 assert.equal(x.archive.head().digest,genesis("v201-test"));
 assert.equal(x.archive.head().sequence,0);
});
test("v208 appends a previously double-reviewed v207 record",t=>{
 const x=setup(t),r=x.addReview();
 const item=x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 assert.equal(item.sequence,1);assert.equal(item.authorization,"DENY");
});
test("v208 two archives form unbroken monotonic hash succession",t=>{
 const x=setup(t),a=x.addReview(),b=x.addReview();
 const first=x.archive.append(a.requestId,x.reviewerTrust,a.digest,x.archive.head().digest);
 const second=x.archive.append(b.requestId,x.reviewerTrust,b.digest,first.digest);
 assert.equal(second.sequence,2);
 assert.notEqual(first.digest,second.digest);
});
test("v208 independent double-signed external latest head validates archive",t=>{
 const x=setup(t),a=x.addReview();
 x.archive.append(a.requestId,x.reviewerTrust,a.digest,x.archive.head().digest);
 const head=x.archive.head();
 assert.equal(x.archive.audit(head,x.signHead(head),x.headTrust,x.reviewerTrust).entries,1);
});
test("v208 externally pinned predecessor blocks concurrent stale append",t=>{
 const x=setup(t),a=x.addReview(),b=x.addReview(),old=x.archive.head().digest;
 x.archive.append(a.requestId,x.reviewerTrust,a.digest,old);
 assert.throws(()=>x.archive.append(b.requestId,x.reviewerTrust,b.digest,old),
  /stale external predecessor/);
});
test("v208 duplicate archived request cannot be appended twice",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 assert.throws(()=>x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest),
  /UNIQUE constraint failed/);
});
test("v208 unsigned or singly signed latest anchor is denied",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 const head=x.archive.head();
 assert.throws(()=>x.archive.audit(head,x.signHead(head,[0]),x.headTrust,x.reviewerTrust),
  /two independent/);
});
test("v208 wrong externally pinned latest anchor is denied",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 const head=x.archive.head(),bad={...head,digest:"0".repeat(64)};
 assert.throws(()=>x.archive.audit(bad,x.signHead(head),x.headTrust,x.reviewerTrust),
  /external latest archive anchor mismatch/);
});
test("v208 truncated archive is denied against externally pinned latest head",t=>{
 const x=setup(t),a=x.addReview(),b=x.addReview();
 x.archive.append(a.requestId,x.reviewerTrust,a.digest,x.archive.head().digest);
 x.archive.append(b.requestId,x.reviewerTrust,b.digest,x.archive.head().digest);
 const head=x.archive.head(),receipts=x.signHead(head);
 x.broker.db.exec("DELETE FROM v208_archive WHERE sequence=2");
 assert.throws(()=>x.archive.audit(head,receipts,x.headTrust,x.reviewerTrust),
  /external latest archive anchor mismatch/);
});
test("v208 in-place archive row replacement invalidates link",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 const head=x.archive.head();
 x.broker.db.prepare("UPDATE v208_archive SET review_digest=? WHERE sequence=1")
  .run("0".repeat(64));
 assert.throws(()=>x.archive.audit(head,x.signHead(head),x.headTrust,x.reviewerTrust),
  /archived review missing or replaced/);
});
test("v208 swapped archive witness signer identity is denied",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 const head=x.archive.head(),receipts=x.signHead(head);
 receipts[0].witnessId="A2";
 assert.throws(()=>x.archive.audit(head,receipts,x.headTrust,x.reviewerTrust),
  /archive witness signature mismatch/);
});
test("v208 duplicate archive witness public key cannot count twice",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 x.headTrust.witnesses[1].publicKeyPem=x.headTrust.witnesses[0].publicKeyPem;
 const head=x.archive.head();
 assert.throws(()=>x.archive.audit(head,x.signHead(head),x.headTrust,x.reviewerTrust),
  /share key material/);
});
test("v208 wrong reviewer signature in retained v207 history fails re-audit",t=>{
 const x=setup(t),r=x.addReview();
 x.archive.append(r.requestId,x.reviewerTrust,r.digest,x.archive.head().digest);
 const head=x.archive.head();
 x.broker.db.prepare("UPDATE v207_adjudications SET reviewer_receipts_json='[]' WHERE request_id=?")
  .run(r.requestId);
 assert.throws(()=>x.archive.audit(head,x.signHead(head),x.headTrust,x.reviewerTrust),
  /archived review bytes mutated/);
});
test("v208 independent head signature cannot be replayed for another archive state",t=>{
 const x=setup(t),a=x.addReview(),b=x.addReview();
 x.archive.append(a.requestId,x.reviewerTrust,a.digest,x.archive.head().digest);
 const oldHead=x.archive.head(),receipts=x.signHead(oldHead);
 x.archive.append(b.requestId,x.reviewerTrust,b.digest,oldHead.digest);
 assert.throws(()=>x.archive.audit(x.archive.head(),receipts,x.headTrust,x.reviewerTrust),
  /archive witness signature mismatch/);
});
