"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis}=require("../security/v192-concurrency-assurance");
const {DOMAIN,payload,verifyReport,comparePublishedViews,auditPublishedPolicy}=
 require("../security/v196-independent-publication");
const {DOMAIN:POLICY_DOMAIN,policyDigest}=require("../security/v195-trust-policy-continuity");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function make(){
 const witnessKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const witnesses=witnessKeys.map((k,i)=>({id:"W"+i,
   publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}));
 const trust={registryId:"publication-test",witnesses,
   floor:{latest:{epoch:0,digest:Z}}};
 const report=(epoch=1,policyHead=A,publicationId="channel-one",signers=[0,1])=>{
   const r={domain:DOMAIN,registryId:"publication-test",epoch,policyHead,publicationId,receipts:[]};
   r.receipts=signers.map(i=>({witnessId:"W"+i,
     signature:sign(null,payload(r),witnessKeys[i].privateKey).toString("base64")}));
   return r;
 };
 return {trust,report,witnessKeys,witnesses};
}
test("v196 validates two independently signed publication observations",()=>{
 const m=make(),r=verifyReport(m.report(),m.trust);
 assert.equal(r.witnesses,2);assert.equal(r.authorization,"DENY");
});
test("v196 identical signed observations are consistent but cannot grant authority",()=>{
 const m=make(),a=m.report(),b=m.report(1,A,"channel-two");
 const result=comparePublishedViews(a,b,m.trust);
 assert.equal(result.verdict,"CONSISTENT_SIGNED_PUBLICATION_OBSERVATIONS_ONLY");
 assert.equal(result.authorization,"DENY");
});
test("v196 two signed conflicting heads at same epoch trigger quarantine",()=>{
 const m=make();
 assert.throws(()=>comparePublishedViews(m.report(1,A),m.report(1,B,"channel-two"),m.trust),
   /SIGNED_SPLIT_VIEW_SAME_EPOCH/);
});
test("v196 a later signed epoch is not automatically considered fresh",()=>{
 const m=make(),result=comparePublishedViews(m.report(1,A),m.report(2,B,"channel-two"),m.trust);
 assert.equal(result.verdict,"DIFFERENT_EPOCHS_NO_FRESHNESS_CLAIM");
});
test("v196 rejects tampered policy head even at advanced epoch",()=>{
 const m=make(),r=m.report(2,A);r.policyHead=B;
 assert.throws(()=>verifyReport(r,m.trust),/signature/);
});
test("v196 rejects tampered publication channel",()=>{
 const m=make(),r=m.report();r.publicationId="changed";
 assert.throws(()=>verifyReport(r,m.trust),/signature/);
});
test("v196 rejects cross-domain replay",()=>{
 const m=make(),r=m.report();r.domain="not-this-domain";
 assert.throws(()=>verifyReport(r,m.trust),/domain/);
});
test("v196 rejects registry identity substitution",()=>{
 const m=make(),r=m.report();r.registryId="impostor";
 assert.throws(()=>verifyReport(r,m.trust),/registry mismatch/);
});
test("v196 refuses one witness",()=>{
 const m=make();assert.throws(()=>verifyReport(m.report(1,A,"one",[0]),m.trust),/independent publication receipts/);
});
test("v196 refuses two receipts from same witness",()=>{
 const m=make(),r=m.report();r.receipts[1]=r.receipts[0];
 assert.throws(()=>verifyReport(r,m.trust),/duplicate witness receipt/);
});
test("v196 refuses public key duplication across identities",()=>{
 const m=make();m.trust.witnesses[2].publicKeyPem=m.witnesses[1].publicKeyPem;
 assert.throws(()=>verifyReport(m.report(),m.trust),/reused witness public key/);
});
test("v196 refuses unpublished untrusted witness",()=>{
 const m=make(),r=m.report();r.receipts[1].witnessId="unknown";
 assert.throws(()=>verifyReport(r,m.trust),/unknown publication witness/);
});
test("v196 trusted lower bound blocks rollback",()=>{
 const m=make();m.trust.floor.latest={epoch:2,digest:A};
 assert.throws(()=>verifyReport(m.report(1,A),m.trust),/rollback/);
});
test("v196 trusted floor blocks same-epoch equivocation",()=>{
 const m=make();m.trust.floor.latest={epoch:1,digest:B};
 assert.throws(()=>verifyReport(m.report(1,A),m.trust),/fork/);
});
test("v196 signed publication must match independently anchored v195 history",()=>{
 const m=make(),k1=generateKeyPairSync("ed25519"),k2=generateKeyPairSync("ed25519");
 const keys=[k1,k2].map((k,i)=>({id:"signer"+i,
   publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString(),
   validFromEpoch:0,revokedAtEpoch:null}));
 const genesisPolicy={registryId:"publication-test",floor:{sequence:0,digest:genesis("publication-test")},keys};
 const head=policyDigest(genesisPolicy);
 const history={domain:POLICY_DOMAIN,genesis:genesisPolicy,transitions:[]};
 const historyPin={registryId:"publication-test",genesisDigest:head,
   floor:{...genesisPolicy.floor},latest:{epoch:0,digest:head}};
 m.trust.floor.latest={epoch:0,digest:head};
 assert.equal(auditPublishedPolicy(m.report(0,head),m.trust,history,historyPin).authorization,"DENY");
 assert.throws(()=>auditPublishedPolicy(m.report(1,A),m.trust,history,historyPin),/diverges/);
});
test("v196 noncanonical signature receipt is denied",()=>{
 const m=make(),r=m.report();r.receipts[0].signature="not-base64";
 assert.throws(()=>verifyReport(r,m.trust),/encoding/);
});
