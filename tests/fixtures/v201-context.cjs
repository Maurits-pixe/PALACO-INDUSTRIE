"use strict";
// Test-only ephemeral keys, isolated SQLite files and signed synthetic conflicts.
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN:REPORT_DOMAIN,payload}=require("../../security/v196-independent-publication");
const {DOMAIN:HISTORY_DOMAIN,genesis:wg,observationPayload,receiptDigest}=
 require("../../security/v197-witness-receipt-continuity");
const {genesis,DurableConflictRegister}=require("../../security/v198-durable-conflict-handoff");
const {DOMAIN:ACCEPT_DOMAIN,exportInclusionProof,acceptancePayload}=
 require("../../security/v199-inclusion-and-acceptance");
const {DurableNonceRegistry}=require("../../security/v200-durable-recipient-nonce");
function build(){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v201-"));
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const recipient=generateKeyPairSync("ed25519");
 const pem=recipient.publicKey.export({format:"pem",type:"spki"}).toString();
 const trust={registryId:"v201-test",witnesses:keys.map((k,i)=>({
  id:"W"+i,publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()
 })),floor:{latest:{epoch:0,digest:"0".repeat(64)}}};
 function report(head,channel){
  const r={domain:REPORT_DOMAIN,registryId:"v201-test",epoch:1,policyHead:head,
   publicationId:channel,receipts:[]};
  r.receipts=[0,1,2].map(i=>({witnessId:"W"+i,
   signature:sign(null,payload(r),keys[i].privateKey).toString("base64")}));
  return r;
 }
 function history(i,head,channel){
  const witnessId="W"+i,registryId="v201-test",r=report(head,channel);
  const x={domain:HISTORY_DOMAIN,registryId,witnessId,sequence:1,
   previousDigest:wg(registryId,witnessId),report:r};
  x.signature=sign(null,observationPayload(x),keys[i].privateKey).toString("base64");
  return {history:{domain:HISTORY_DOMAIN,registryId,witnessId,entries:[x]},
   pin:{registryId,witnessId,genesisDigest:wg(registryId,witnessId),
    latest:{sequence:1,digest:receiptDigest(x)}}};
 }
 const a=history(0,"a".repeat(64),"one"),b=history(1,"b".repeat(64),"two");
 const pair={left:a.history,right:b.history,leftPin:a.pin,rightPin:b.pin};
 const conflict=new DurableConflictRegister(path.join(dir,"conflicts.sqlite"),"v201-test");
 conflict.bootstrap(genesis("v201-test"));
 const accepted=conflict.append(pair,trust,conflict.head().digest);
 const proof=exportInclusionProof(conflict,1,"reviewer",accepted.digest);
 const nonce="once-v201";
 const expected={nonce,registryId:"v201-test",recipientId:"reviewer",authenticatedHead:accepted.digest};
 const receipt={domain:ACCEPT_DOMAIN,recipientId:"reviewer",nonce,
  signature:sign(null,acceptancePayload(proof,"reviewer",nonce),recipient.privateKey).toString("base64")};
 const dbFile=path.join(dir,"nonces.sqlite"),db=new DurableNonceRegistry(dbFile);
 db.issue(proof,trust,pem,expected);
 const context={dbFile,proof,trust,pem,expected,receipt};
 const contextPath=path.join(dir,"context.json");
 fs.writeFileSync(contextPath,JSON.stringify(context));
 return {dir,db,conflict,context,contextPath,close(){
  try{db.close();}catch{}try{conflict.close();}catch{}
  fs.rmSync(dir,{recursive:true,force:true});
 }};
}
module.exports={build};
