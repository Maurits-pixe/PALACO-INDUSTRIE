"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN:REPORT_DOMAIN,payload}=require("../security/v196-independent-publication");
const {DOMAIN:HISTORY_DOMAIN,genesis:wg,observationPayload,receiptDigest}=
 require("../security/v197-witness-receipt-continuity");
const {genesis,DurableConflictRegister,verifyHandoff}=
 require("../security/v198-durable-conflict-handoff");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function material(){
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const witnesses=keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}));
 const trust={registryId:"v198-test",witnesses,floor:{latest:{epoch:0,digest:Z}}};
 function report(epoch,head,channel){
  const r={domain:REPORT_DOMAIN,registryId:"v198-test",epoch,policyHead:head,
   publicationId:channel,receipts:[]};
  r.receipts=[0,1,2].map(i=>({witnessId:"W"+i,
   signature:sign(null,payload(r),keys[i].privateKey).toString("base64")}));
  return r;
 }
 function history(witness,items){
  const witnessId="W"+witness,h={domain:HISTORY_DOMAIN,registryId:"v198-test",witnessId,entries:[]};
  let previous=wg(h.registryId,witnessId);
  for(const r of items){
   const entry={domain:HISTORY_DOMAIN,registryId:h.registryId,witnessId,
     sequence:h.entries.length+1,previousDigest:previous,report:r};
   entry.signature=sign(null,observationPayload(entry),keys[witness].privateKey).toString("base64");
   previous=receiptDigest(entry);h.entries.push(entry);
  }
  return {history:h,pin:{registryId:"v198-test",witnessId,
   genesisDigest:wg("v198-test",witnessId),latest:{sequence:items.length,digest:previous}}};
 }
 function pair(headA=A,headB=B){
  const left=history(0,[report(1,headA,"channel-a")]);
  const right=history(1,[report(1,headB,"channel-b")]);
  return {left:left.history,right:right.history,leftPin:left.pin,rightPin:right.pin};
 }
 return {trust,pair};
}
function ready(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v198-"));
 const file=path.join(dir,"conflicts.sqlite");
 const db=new DurableConflictRegister(file,"v198-test");
 db.bootstrap(genesis("v198-test"));
 t.after(()=>{try{db.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
 return {db,file};
}
test("v198 records a verified split-view and audits exact head",t=>{
 const {db}=ready(t),m=material();
 const result=db.append(m.pair(),m.trust,db.head().digest);
 assert.equal(result.authorization,"DENY");
 assert.equal(db.audit(result.digest).sequence,1);
});
test("v198 refuses two agreeing signed histories",t=>{
 const {db}=ready(t),m=material();
 assert.throws(()=>db.append(m.pair(A,A),m.trust,db.head().digest),/no signed same-epoch conflict/);
 assert.equal(db.head().sequence,0);
});
test("v198 refuses replay of same signed conflict",t=>{
 const {db}=ready(t),m=material();
 db.append(m.pair(),m.trust,db.head().digest);
 assert.throws(()=>db.append(m.pair(),m.trust,db.head().digest),/duplicate conflict replay/);
 assert.equal(db.head().sequence,1);
});
test("v198 refuses stale external predecessor with no partial row",t=>{
 const {db}=ready(t),m=material(),previous=db.head().digest;
 db.append(m.pair(),m.trust,previous);
 assert.throws(()=>db.append(m.pair(B,A),m.trust,previous),/stale external conflict head/);
 assert.equal(db.head().sequence,1);
});
test("v198 retains signed conflict across new SQLite handle",t=>{
 const {db,file}=ready(t),m=material(),record=db.append(m.pair(),m.trust,db.head().digest);
 const reopened=new DurableConflictRegister(file,"v198-test");
 try{assert.equal(reopened.audit(record.digest).sequence,1);}finally{reopened.close();}
});
test("v198 detects modified archived evidence",t=>{
 const {db}=ready(t),m=material(),record=db.append(m.pair(),m.trust,db.head().digest);
 db.db.prepare("UPDATE v198_conflicts SET evidence_json=? WHERE sequence=1").run("{}");
 assert.throws(()=>db.audit(record.digest),/evidence chain corrupted/);
});
test("v198 detects missing durable evidence",t=>{
 const {db}=ready(t),m=material(),record=db.append(m.pair(),m.trust,db.head().digest);
 db.db.prepare("DELETE FROM v198_conflicts WHERE sequence=1").run();
 assert.throws(()=>db.audit(record.digest),/history length mismatch/);
});
test("v198 refuses wrong independently supplied audit head",t=>{
 const {db}=ready(t),m=material();
 db.append(m.pair(),m.trust,db.head().digest);
 assert.throws(()=>db.audit(Z),/authenticated conflict head mismatch/);
});
test("v198 exports recipient-bound evidence verifiable offline",t=>{
 const {db}=ready(t),m=material(),record=db.append(m.pair(),m.trust,db.head().digest);
 const bundle=db.exportHandoff(1,"reviewer-B",record.digest);
 const verified=verifyHandoff(bundle,m.trust,{registryId:"v198-test",
   recipientId:"reviewer-B",authenticatedHead:record.digest});
 assert.equal(verified.authorization,"DENY");
 assert.equal(verified.incidentId,record.incidentId);
});
test("v198 handoff recipient substitution denied",t=>{
 const {db}=ready(t),m=material(),r=db.append(m.pair(),m.trust,db.head().digest);
 const bundle=db.exportHandoff(1,"reviewer-B",r.digest);
 assert.throws(()=>verifyHandoff(bundle,m.trust,{registryId:"v198-test",
   recipientId:"reviewer-C",authenticatedHead:r.digest}),/identity or anchor mismatch/);
});
test("v198 handoff archive mutation denied",t=>{
 const {db}=ready(t),m=material(),r=db.append(m.pair(),m.trust,db.head().digest);
 const bundle={...db.exportHandoff(1,"reviewer-B",r.digest),evidenceJson:"{}"};
 assert.throws(()=>verifyHandoff(bundle,m.trust,{registryId:"v198-test",
   recipientId:"reviewer-B",authenticatedHead:r.digest}),/archive integrity mismatch/);
});
test("v198 handoff refuses substituted witness trust",t=>{
 const {db}=ready(t),m=material(),r=db.append(m.pair(),m.trust,db.head().digest);
 const bundle=db.exportHandoff(1,"reviewer-B",r.digest);
 assert.throws(()=>verifyHandoff(bundle,{...m.trust,registryId:"impostor"},{
   registryId:"v198-test",recipientId:"reviewer-B",authenticatedHead:r.digest}),/witness policy differs/);
});
test("v198 refuses forged witness history without durable mutation",t=>{
 const {db}=ready(t),m=material(),pair=m.pair();
 pair.left.entries[0].signature="!";
 assert.throws(()=>db.append(pair,m.trust,db.head().digest),/encoding/);
 assert.equal(db.head().sequence,0);
});
test("v198 bootstrap is single use",t=>{
 const {db}=ready(t);
 assert.throws(()=>db.bootstrap(genesis("v198-test")),/bootstrap replay/);
});
