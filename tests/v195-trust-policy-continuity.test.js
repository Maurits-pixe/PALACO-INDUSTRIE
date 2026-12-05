"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis}=require("../security/v192-concurrency-assurance");
const {DOMAIN,policyDigest,transitionPayload,policyHead,verifyPolicyHistory,verifyAgainstHistory}=
 require("../security/v195-trust-policy-continuity");
const {DOMAIN:CP_DOMAIN,payload:cpPayload}=require("../security/v194-signed-external-checkpoint");
const A="a".repeat(64),Z="0".repeat(64);
function make(){
 const privateKeys={};
 function key(id,from=0){
   const pair=generateKeyPairSync("ed25519");privateKeys[id]=pair.privateKey;
   return {id,publicKeyPem:pair.publicKey.export({format:"pem",type:"spki"}).toString(),
     validFromEpoch:from,revokedAtEpoch:null};
 }
 const a=key("A"),b=key("B"),c=key("C",1);
 const genesisPolicy={registryId:"v195-test",floor:{sequence:0,digest:genesis("v195-test")},keys:[a,b]};
 const history={domain:DOMAIN,genesis:genesisPolicy,transitions:[]};
 const pin={registryId:"v195-test",genesisDigest:policyDigest(genesisPolicy),
   floor:{...genesisPolicy.floor},latest:{epoch:0,digest:policyDigest(genesisPolicy)}};
 function add(policy,signers=["A","B"]){
   const epoch=history.transitions.length+1,previousDigest=pin.latest.digest;
   const transition={domain:DOMAIN,epoch,previousDigest,policy,signatures:[]};
   const bytes=transitionPayload(transition);
   transition.signatures=signers.map(signerId=>({
     signerId,signature:sign(null,bytes,privateKeys[signerId]).toString("base64")
   }));
   history.transitions.push(transition);
   pin.latest={epoch,digest:policyHead(previousDigest,epoch,policy)};
   return transition;
 }
 function checkpoint(epoch=1,signers=["A","C"]){
   const cp={domain:CP_DOMAIN,registryId:"v195-test",sequence:0,
     headDigest:genesis("v195-test"),epoch,signatures:[]};
   cp.signatures=signers.map(signerId=>({signerId,
     signature:sign(null,cpPayload(cp),privateKeys[signerId]).toString("base64")}));
   return cp;
 }
 return {a,b,c,history,pin,add,checkpoint,key};
}
test("v195 accepts anchored genesis but never grants authority",()=>{
 const m=make(),v=verifyPolicyHistory(m.history,m.pin);
 assert.equal(v.epoch,0);assert.equal(v.authorization,"DENY");
});
test("v195 validates signed addition of independently keyed successor",()=>{
 const m=make();m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 assert.equal(verifyPolicyHistory(m.history,m.pin).epoch,1);
});
test("v195 rejects trust genesis substitution",()=>{
 const m=make();m.history.genesis.keys[0].id="Z";
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/genesis mismatch/);
});
test("v195 rejects stale authenticated latest anchor",()=>{
 const m=make(),old={...m.pin.latest};
 m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 m.pin.latest=old;
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/latest policy anchor mismatch/);
});
test("v195 rejects broken predecessor digest chain",()=>{
 const m=make();const t=m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 t.previousDigest=Z;
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/chain or identity/);
});
test("v195 rejects modified policy bytes under signatures",()=>{
 const m=make();const t=m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 t.policy.keys[2].id="D";
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/signature mismatch/);
});
test("v195 denies duplicate predecessor witnesses",()=>{
 const m=make();const t=m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 t.signatures[1]=t.signatures[0];
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/duplicate witness/);
});
test("v195 rejects unilateral replacement of existing signer key",()=>{
 const m=make();const other=m.key("new");
 m.add({...m.history.genesis,keys:[{...m.a,publicKeyPem:other.publicKeyPem},m.b,m.c]});
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/key replacement/);
});
test("v195 denies retroactive key activation",()=>{
 const m=make();m.add({...m.history.genesis,keys:[m.a,m.b,{...m.c,validFromEpoch:0}]});
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/retroactive signer activation/);
});
test("v195 prevents floor rollback",()=>{
 const m=make();m.add({...m.history.genesis,floor:{sequence:0,digest:A},keys:[m.a,m.b,m.c]});
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/floor rollback or equivocation/);
});
test("v195 independently signed key revocation prevents later checkpoint signing",()=>{
 const m=make();
 m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 m.add({...m.history.genesis,keys:[{...m.a,revokedAtEpoch:2},m.b,m.c]});
 assert.equal(verifyPolicyHistory(m.history,m.pin).epoch,2);
 assert.throws(()=>verifyAgainstHistory(m.checkpoint(2,["A","C"]),m.history,m.pin),/revoked/);
 assert.equal(verifyAgainstHistory(m.checkpoint(2,["B","C"]),m.history,m.pin).authorization,"DENY");
});
test("v195 prohibits removal of revoked signer history",()=>{
 const m=make();m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 m.add({...m.history.genesis,keys:[m.b,m.c]});
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/removed signer/);
});
test("v195 rejects revocation rollback",()=>{
 const m=make();
 m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 m.add({...m.history.genesis,keys:[{...m.a,revokedAtEpoch:2},m.b,m.c]});
 m.add({...m.history.genesis,keys:[m.a,m.b,m.c]},["B","C"]);
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/revocation rollback/);
});
test("v195 rejects untrusted historical policy epoch checkpoints",()=>{
 const m=make();m.add({...m.history.genesis,keys:[m.a,m.b,m.c]});
 assert.throws(()=>verifyAgainstHistory(m.checkpoint(0,["A","B"]),m.history,m.pin),/predates latest/);
});
test("v195 denies unauthorized successor signing of the transition that introduces it",()=>{
 const m=make();m.add({...m.history.genesis,keys:[m.a,m.b,m.c]},["A","C"]);
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/signer not active/);
});
test("v195 keeps two active signer keys at every epoch",()=>{
 const m=make();m.add({...m.history.genesis,keys:[{...m.a,revokedAtEpoch:1},m.b]});
 assert.throws(()=>verifyPolicyHistory(m.history,m.pin),/insufficient active/);
});
