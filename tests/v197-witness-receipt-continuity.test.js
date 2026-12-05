"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN,genesis,observationPayload,receiptDigest,verifyHistory,compareHistories}=
 require("../security/v197-witness-receipt-continuity");
const {DOMAIN:PUBLICATION,payload}=require("../security/v196-independent-publication");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function make(){
 const privateKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const witnesses=privateKeys.map((k,i)=>({id:"W"+i,
   publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}));
 const trust={registryId:"v197-test",witnesses,floor:{latest:{epoch:0,digest:Z}}};
 const report=(epoch=1,policyHead=A,publicationId="source",signers=[0,1])=>{
   const value={domain:PUBLICATION,registryId:"v197-test",epoch,policyHead,publicationId,receipts:[]};
   value.receipts=signers.map(i=>({witnessId:"W"+i,
     signature:sign(null,payload(value),privateKeys[i].privateKey).toString("base64")}));
   return value;
 };
 const history=(witness=0,reports=[])=>{
   const witnessId="W"+witness,history={domain:DOMAIN,registryId:"v197-test",witnessId,entries:[]};
   let previous=genesis("v197-test",witnessId);
   for(const r of reports){
     const entry={domain:DOMAIN,registryId:"v197-test",witnessId,
       sequence:history.entries.length+1,previousDigest:previous,report:r};
     entry.signature=sign(null,observationPayload(entry),privateKeys[witness].privateKey).toString("base64");
     history.entries.push(entry);previous=receiptDigest(entry);
   }
   const pin={registryId:"v197-test",witnessId,genesisDigest:genesis("v197-test",witnessId),
     latest:{sequence:history.entries.length,digest:previous}};
   return {history,pin};
 };
 return {trust,report,history,privateKeys};
}
test("v197 verifies anchored single-witness receipt history",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 assert.equal(verifyHistory(a.history,m.trust,a.pin).sequence,1);
});
test("v197 verifies two distinct witness histories agreeing on epoch",()=>{
 const m=make(),r=m.report(),a=m.history(0,[r]),b=m.history(1,[r]);
 const value=compareHistories(a.history,b.history,m.trust,a.pin,b.pin);
 assert.equal(value.comparedEpochs,1);assert.equal(value.authorization,"DENY");
});
test("v197 flags distinct signed policy heads on same epoch",()=>{
 const m=make(),a=m.history(0,[m.report(1,A)]),b=m.history(1,[m.report(1,B,"other")]);
 assert.throws(()=>compareHistories(a.history,b.history,m.trust,a.pin,b.pin),/SIGNED_PUBLICATION_SPLIT_VIEW/);
});
test("v197 different epochs give no freshness assurance",()=>{
 const m=make(),a=m.history(0,[m.report(1,A)]),b=m.history(1,[m.report(2,B)]);
 assert.match(compareHistories(a.history,b.history,m.trust,a.pin,b.pin).verdict,/NO_FRESHNESS_CLAIM/);
});
test("v197 refuses reordered witness entries",()=>{
 const m=make(),a=m.history(0,[m.report(1),m.report(2,B)]);
 a.history.entries.reverse();
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/chain gap or fork/);
});
test("v197 refuses missing receipt from history",()=>{
 const m=make(),a=m.history(0,[m.report(1),m.report(2,B)]);
 a.history.entries.shift();
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/chain gap or fork/);
});
test("v197 refuses stale externally pinned latest head",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.pin.latest.digest=Z;
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/external witness head mismatch/);
});
test("v197 refuses altered history signature",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.history.entries[0].signature="!";
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/encoding/);
});
test("v197 refuses witness ID substitution",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.history.witnessId="W1";
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/identity mismatch/);
});
test("v197 cannot accept a publication the witness did not sign",()=>{
 const m=make(),a=m.history(2,[m.report(1,A,"source",[0,1])]);
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/did not attest publication/);
});
test("v197 refuses swapped publication contents after signing",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.history.entries[0].report.policyHead=B;
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/publication witness signature/);
});
test("v197 refuses replay across domains",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.history.entries[0].domain="wrong";
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/observation domain/);
});
test("v197 refuses malformed externally pinned genesis",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 a.pin.genesisDigest=Z;
 assert.throws(()=>verifyHistory(a.history,m.trust,a.pin),/external witness genesis mismatch/);
});
test("v197 identical witnessed histories are recognized without authority",()=>{
 const m=make(),a=m.history(0,[m.report()]);
 const result=compareHistories(a.history,a.history,m.trust,a.pin,a.pin);
 assert.equal(result.verdict,"IDENTICAL_SIGNED_WITNESS_HISTORIES_ONLY");
 assert.equal(result.authorization,"DENY");
});
test("v197 full witness-history replacement conflicts with independent trusted pin",()=>{
 const m=make(),a=m.history(0,[m.report(1,A)]);
 const alternative=m.history(0,[m.report(1,B)]);
 assert.throws(()=>verifyHistory(alternative.history,m.trust,a.pin),/external witness head mismatch/);
});
