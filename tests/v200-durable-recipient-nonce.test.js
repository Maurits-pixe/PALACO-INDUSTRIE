"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN:REPORT_DOMAIN,payload}=require("../security/v196-independent-publication");
const {DOMAIN:HISTORY_DOMAIN,genesis:wg,observationPayload,receiptDigest}=
 require("../security/v197-witness-receipt-continuity");
const {genesis,DurableConflictRegister}=require("../security/v198-durable-conflict-handoff");
const {DOMAIN:ACCEPT_DOMAIN,exportInclusionProof,acceptancePayload}=
 require("../security/v199-inclusion-and-acceptance");
const {DurableNonceRegistry}=require("../security/v200-durable-recipient-nonce");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function create(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v200-"));
 const witnesses=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const recipient=generateKeyPairSync("ed25519");
 const pem=recipient.publicKey.export({format:"pem",type:"spki"}).toString();
 const trust={registryId:"v200-test",witnesses:witnesses.map((k,i)=>({
  id:"W"+i,publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()
 })),floor:{latest:{epoch:0,digest:Z}}};
 const report=(head,channel)=>{
  const x={domain:REPORT_DOMAIN,registryId:"v200-test",epoch:1,policyHead:head,
   publicationId:channel,receipts:[]};
  x.receipts=[0,1,2].map(i=>({witnessId:"W"+i,
   signature:sign(null,payload(x),witnesses[i].privateKey).toString("base64")}));
  return x;
 };
 const history=(witness,head,channel)=>{
  const witnessId="W"+witness,registryId="v200-test",r=report(head,channel);
  const x={domain:HISTORY_DOMAIN,registryId,witnessId,sequence:1,
   previousDigest:wg(registryId,witnessId),report:r};
  x.signature=sign(null,observationPayload(x),witnesses[witness].privateKey).toString("base64");
  return {history:{domain:HISTORY_DOMAIN,registryId,witnessId,entries:[x]},
   pin:{registryId,witnessId,genesisDigest:wg(registryId,witnessId),
    latest:{sequence:1,digest:receiptDigest(x)}}};
 };
 const left=history(0,A,"channel-a"),right=history(1,B,"channel-b");
 const pair={left:left.history,right:right.history,leftPin:left.pin,rightPin:right.pin};
 const conflict=new DurableConflictRegister(path.join(dir,"conflict.sqlite"),"v200-test");
 conflict.bootstrap(genesis("v200-test"));
 const accepted=conflict.append(pair,trust,conflict.head().digest);
 const proof=exportInclusionProof(conflict,1,"reviewer",accepted.digest);
 const nonceDbFile=path.join(dir,"nonce.sqlite");
 const db=new DurableNonceRegistry(nonceDbFile);
 const expected=(nonce="challenge-one")=>({
  nonce,registryId:"v200-test",recipientId:"reviewer",authenticatedHead:accepted.digest
 });
 const receipt=(nonce="challenge-one")=>({domain:ACCEPT_DOMAIN,recipientId:"reviewer",nonce,
  signature:sign(null,acceptancePayload(proof,"reviewer",nonce),recipient.privateKey).toString("base64")});
 t.after(()=>{try{db.close();}catch{}try{conflict.close();}catch{}
  fs.rmSync(dir,{recursive:true,force:true});});
 return {db,nonceDbFile,trust,pem,proof,expected,receipt};
}
test("v200 registers pending challenge without authorizing P.P. issuance",t=>{
 const x=create(t),result=x.db.issue(x.proof,x.trust,x.pem,x.expected());
 assert.equal(result.verdict,"CHALLENGE_REGISTERED_ONLY");assert.equal(result.authorization,"DENY");
});
test("v200 valid recipient acceptance consumes challenge exactly once",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 const result=x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
 assert.equal(result.verdict,"ACCEPTANCE_RECORDED_ONCE_ONLY");
 assert.equal(result.authorization,"DENY");
 assert.throws(()=>x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected()),/consumed/);
});
test("v200 same nonce cannot be issued again even after consumption",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
 assert.throws(()=>x.db.issue(x.proof,x.trust,x.pem,x.expected()),/already issued/);
});
test("v200 consumption survives database reopen and rejects replay",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
 const second=new DurableNonceRegistry(x.nonceDbFile);
 try{assert.throws(()=>second.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected()),/consumed/);}
 finally{second.close();}
});
test("v200 separate SQLite handles cannot consume same challenge twice",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 const other=new DurableNonceRegistry(x.nonceDbFile);
 try{
  x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
  assert.throws(()=>other.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected()),/consumed/);
 }finally{other.close();}
});
test("v200 unsigned acceptance cannot consume challenge",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 assert.throws(()=>x.db.consume(x.proof,{domain:ACCEPT_DOMAIN,
  recipientId:"reviewer",nonce:"challenge-one"},x.pem,x.trust,x.expected()),/signature encoding/);
 assert.equal(x.db.audit(x.db.snapshot()).challenges,1);
});
test("v200 wrong nonce cannot consume and original challenge remains valid",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 assert.throws(()=>x.db.consume(x.proof,x.receipt("other"),x.pem,x.trust,
  x.expected("other")),/unknown/);
 assert.equal(x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected()).authorization,"DENY");
});
test("v200 substituted recipient public key denied",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 const impostor=generateKeyPairSync("ed25519");
 assert.throws(()=>x.db.consume(x.proof,x.receipt(),
  impostor.publicKey.export({format:"pem",type:"spki"}).toString(),x.trust,x.expected()),
  /recipient binding mismatch/);
 assert.equal(x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected()).authorization,"DENY");
});
test("v200 audit validates pending and consumed rows against authenticated snapshots",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 const pending=x.db.snapshot();
 assert.equal(x.db.audit(pending).challenges,1);
 x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
 const consumed=x.db.snapshot();
 assert.notEqual(pending,consumed);
 assert.equal(x.db.audit(consumed).challenges,1);
 assert.throws(()=>x.db.audit(pending),/external nonce snapshot mismatch/);
});
test("v200 audit detects a forged or altered persisted receipt",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 x.db.consume(x.proof,x.receipt(),x.pem,x.trust,x.expected());
 x.db.db.prepare("UPDATE v200_challenges SET receipt_signature='!' WHERE nonce=?")
   .run("challenge-one");
 assert.throws(()=>x.db.audit(x.db.snapshot()),/signature encoding/);
});
test("v200 audit detects altered stored proof bytes",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 x.db.db.prepare("UPDATE v200_challenges SET proof_json='{}' WHERE nonce=?")
  .run("challenge-one");
 assert.throws(()=>x.db.audit(x.db.snapshot()));
});
test("v200 one-time challenge is globally unique across recipients",t=>{
 const x=create(t);x.db.issue(x.proof,x.trust,x.pem,x.expected());
 assert.throws(()=>x.db.issue(x.proof,x.trust,x.pem,x.expected()),/already issued/);
});
