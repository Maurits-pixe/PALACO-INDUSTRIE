"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN:REPORT_DOMAIN,payload}=require("../security/v196-independent-publication");
const {DOMAIN:HISTORY_DOMAIN,genesis:wg,observationPayload,receiptDigest}=
 require("../security/v197-witness-receipt-continuity");
const {genesis,DurableConflictRegister}=require("../security/v198-durable-conflict-handoff");
const {DOMAIN,exportInclusionProof,verifyInclusionProof,acceptancePayload,
 verifyRecipientAcceptance}=require("../security/v199-inclusion-and-acceptance");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function material(){
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const recipient=generateKeyPairSync("ed25519");
 const recipientPublicKeyPem=recipient.publicKey.export({format:"pem",type:"spki"}).toString();
 const witnesses=keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}));
 const trust={registryId:"v199-test",witnesses,floor:{latest:{epoch:0,digest:Z}}};
 function report(epoch,head,channel){
  const r={domain:REPORT_DOMAIN,registryId:"v199-test",epoch,policyHead:head,
   publicationId:channel,receipts:[]};
  r.receipts=[0,1,2].map(i=>({witnessId:"W"+i,
   signature:sign(null,payload(r),keys[i].privateKey).toString("base64")}));
  return r;
 }
 function history(witness,items){
  const witnessId="W"+witness,h={domain:HISTORY_DOMAIN,registryId:"v199-test",witnessId,entries:[]};
  let previous=wg(h.registryId,witnessId);
  for(const r of items){
   const entry={domain:HISTORY_DOMAIN,registryId:h.registryId,witnessId,
     sequence:h.entries.length+1,previousDigest:previous,report:r};
   entry.signature=sign(null,observationPayload(entry),keys[witness].privateKey).toString("base64");
   previous=receiptDigest(entry);h.entries.push(entry);
  }
  return {history:h,pin:{registryId:"v199-test",witnessId,
   genesisDigest:wg("v199-test",witnessId),latest:{sequence:items.length,digest:previous}}};
 }
 function pair(a=A,b=B,epoch=1){
  const x=history(0,[report(epoch,a,"source-one")]);
  const y=history(1,[report(epoch,b,"source-two")]);
  return {left:x.history,right:y.history,leftPin:x.pin,rightPin:y.pin};
 }
 function signReceipt(proof,nonce="challenge-one",recipientId="auditor"){
  return {domain:DOMAIN,recipientId,nonce,
   signature:sign(null,acceptancePayload(proof,recipientId,nonce),recipient.privateKey).toString("base64")};
 }
 return {trust,pair,signReceipt,recipientPublicKeyPem};
}
function ready(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v199-"));
 const db=new DurableConflictRegister(path.join(dir,"conflicts.sqlite"),"v199-test");
 db.bootstrap(genesis("v199-test"));
 t.after(()=>{db.close();fs.rmSync(dir,{recursive:true,force:true});});
 return db;
}
function proof(t){
 const m=material(),db=ready(t);
 const accepted=db.append(m.pair(),m.trust,db.head().digest);
 const inclusion=exportInclusionProof(db,1,"auditor",accepted.digest);
 const expected={registryId:"v199-test",recipientId:"auditor",
  authenticatedHead:accepted.digest,nonce:"challenge-one"};
 return {m,db,accepted,inclusion,expected};
}
test("v199 full-chain proof verifies incident inclusion against external head",t=>{
 const {m,inclusion,expected}=proof(t);
 const r=verifyInclusionProof(inclusion,m.trust,expected);
 assert.equal(r.sequence,1);assert.equal(r.totalRows,1);assert.equal(r.authorization,"DENY");
});
test("v199 recipient acceptance Ed25519 signature binds exact proof and challenge",t=>{
 const {m,inclusion,expected}=proof(t);
 const r=verifyRecipientAcceptance(inclusion,m.signReceipt(inclusion),
   m.recipientPublicKeyPem,m.trust,expected);
 assert.equal(r.nonce,"challenge-one");assert.equal(r.authorization,"DENY");
});
test("v199 rejects recipient signature for another challenge",t=>{
 const {m,inclusion,expected}=proof(t);
 assert.throws(()=>verifyRecipientAcceptance(inclusion,m.signReceipt(inclusion,"old-challenge"),
   m.recipientPublicKeyPem,m.trust,expected),/challenge mismatch/);
});
test("v199 rejects recipient substitution before signature validation",t=>{
 const {m,inclusion,expected}=proof(t);
 assert.throws(()=>verifyRecipientAcceptance(inclusion,m.signReceipt(inclusion),
   m.recipientPublicKeyPem,m.trust,{...expected,recipientId:"impostor"}),/inclusion identity/);
});
test("v199 refuses a different recipient public key",t=>{
 const {m,inclusion,expected}=proof(t);
 const impostor=generateKeyPairSync("ed25519");
 assert.throws(()=>verifyRecipientAcceptance(inclusion,m.signReceipt(inclusion),
   impostor.publicKey.export({format:"pem",type:"spki"}).toString(),m.trust,expected),
   /acceptance signature mismatch/);
});
test("v199 rejects noncanonical acceptance signature",t=>{
 const {m,inclusion,expected}=proof(t),receipt=m.signReceipt(inclusion);
 receipt.signature="not-base64";
 assert.throws(()=>verifyRecipientAcceptance(inclusion,receipt,
   m.recipientPublicKeyPem,m.trust,expected),/signature encoding/);
});
test("v199 refuses shortened inclusion chain",t=>{
 const {m,inclusion,expected}=proof(t);
 inclusion.rows=[];
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,expected),/missing or oversized/);
});
test("v199 detects missing or reordered inclusion rows for two incidents",t=>{
 const {m,db}=proof(t),second=db.append(m.pair(B,A,2),m.trust,db.head().digest);
 const inclusion=exportInclusionProof(db,1,"auditor",second.digest);
 const expected={registryId:"v199-test",recipientId:"auditor",authenticatedHead:second.digest};
 assert.equal(verifyInclusionProof(inclusion,m.trust,expected).totalRows,2);
 inclusion.rows.reverse();
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,expected),/chain gap/);
});
test("v199 detects fabricated sibling row digest",t=>{
 const {m,inclusion,expected}=proof(t);
 inclusion.rows[0].digest=Z;
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,expected),/hash chain mismatch/);
});
test("v199 denies selected conflict substitution even under unchanged chain",t=>{
 const {m,inclusion,expected}=proof(t);
 inclusion.handoff.incidentId=Z;
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,expected),/handoff incident mismatch/);
});
test("v199 refuses a mismatched externally authenticated root",t=>{
 const {m,inclusion,expected}=proof(t);
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,
   {...expected,authenticatedHead:Z}),/external anchor mismatch/);
});
test("v199 refusal when signed witness policy is substituted",t=>{
 const {m,inclusion,expected}=proof(t);
 assert.throws(()=>verifyInclusionProof(inclusion,{...m.trust,registryId:"other"},expected),
   /witness policy differs/);
});
test("v199 selected incident must actually be included at selected sequence",t=>{
 const {m,inclusion,expected}=proof(t);
 inclusion.rows[0].incidentId=Z;
 assert.throws(()=>verifyInclusionProof(inclusion,m.trust,expected),/hash chain mismatch/);
});
test("v199 unsigned receipt never indicates acceptance",t=>{
 const {m,inclusion,expected}=proof(t);
 assert.throws(()=>verifyRecipientAcceptance(inclusion,{domain:DOMAIN,
   recipientId:"auditor",nonce:"challenge-one"},m.recipientPublicKeyPem,m.trust,expected),
   /signature encoding/);
});
test("v199 receipt signature becomes invalid after proof modification",t=>{
 const {m,inclusion,expected}=proof(t),receipt=m.signReceipt(inclusion);
 inclusion.rows.push({...inclusion.rows[0],sequence:2});
 assert.throws(()=>verifyRecipientAcceptance(inclusion,receipt,m.recipientPublicKeyPem,
   m.trust,expected),/hash chain mismatch/);
});
test("v199 refuses export for absent sequence",t=>{
 const {db,accepted}=proof(t);
 assert.throws(()=>exportInclusionProof(db,2,"auditor",accepted.digest),/inclusion row absent/);
});
