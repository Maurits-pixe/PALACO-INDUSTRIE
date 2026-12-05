"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const path=require("node:path");
const {fork}=require("node:child_process");
const {generateKeyPairSync,sign}=require("node:crypto");
const {build}=require("./fixtures/v201-context.cjs");
const {DOMAIN,genesis,attestationBytes,linkedDigest,verifySnapshotHistory,
 auditLatestNonceSnapshot}=require("../security/v201-nonce-snapshot-succession");
function setup(t){
 const fixture=build();t.after(()=>fixture.close());
 return fixture;
}
function witnesses(){
 const privateKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:privateKeys.map((k,i)=>({id:"auditor"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const registerId="recipient-v201",history={domain:DOMAIN,registerId,entries:[]};
 const pin={registerId,genesisDigest:genesis(registerId),
  latest:{sequence:0,digest:genesis(registerId)}};
 function add(snapshot,eventId,indices=[0,1]){
  const e={domain:DOMAIN,registerId,sequence:history.entries.length+1,
   previous:pin.latest.digest,snapshot,eventId,signatures:[]};
  const bytes=attestationBytes(e);
  e.signatures=indices.map(i=>({witnessId:"auditor"+i,
   signature:sign(null,bytes,privateKeys[i].privateKey).toString("base64")}));
  history.entries.push(e);
  pin.latest={sequence:history.entries.length,digest:linkedDigest(e)};
  return e;
 }
 return {history,trust,pin,add,privateKeys};
}
function race(contextPath,count){
 const script=path.join(__dirname,"fixtures/v201-consume-worker.cjs");
 return new Promise((resolve,reject)=>{
  const workers=[],messages=[],ready=new Set();
  let finished=0,settled=false;
  const fail=(e)=>{
   if(settled)return;settled=true;
   for(const c of workers)c.kill("SIGKILL");
   reject(e);
  };
  const timer=setTimeout(()=>fail(new Error("worker race exceeded 20 seconds")),20000);
  function finish(){
   if(!settled&&finished===count){
    settled=true;clearTimeout(timer);resolve(messages);
   }
  }
  for(let i=0;i<count;i++){
   const child=fork(script,[contextPath],{stdio:["ignore","ignore","ignore","ipc"]});
   workers.push(child);
   child.on("error",fail);
   child.on("message",m=>{
    if(m.verdict==="READY"){
     ready.add(child.pid);
     if(ready.size===count)for(const w of workers)w.send("GO");
    }else messages.push(m);
   });
   child.on("exit",(code,signal)=>{
    if(code!==0||signal)fail(new Error("worker exited abnormally"));
    finished++;finish();
   });
  }
 });
}
test("v201 twelve independent processes consume exactly one nonce",async t=>{
 const x=setup(t),reports=await race(x.contextPath,12);
 assert.equal(reports.filter(m=>m.verdict==="WIN").length,1);
 assert.equal(reports.filter(m=>m.verdict==="DENY").length,11);
 assert.equal(reports.every(m=>m.authorization==="DENY"||m.verdict==="DENY"),true);
});
test("v201 replay from separate process after completed burst is always denied",async t=>{
 const x=setup(t);
 await race(x.contextPath,6);
 const replay=await race(x.contextPath,4);
 assert.equal(replay.filter(r=>r.verdict==="WIN").length,0);
 assert.equal(replay.filter(r=>r.verdict==="DENY").length,4);
});
test("v201 committed consumption survives process exits and fresh SQLite connection",async t=>{
 const x=setup(t);
 await race(x.contextPath,8);
 const reopened=new (require("../security/v200-durable-recipient-nonce").DurableNonceRegistry)(x.context.dbFile);
 try{
  assert.equal(reopened.audit(reopened.snapshot()).challenges,1);
  assert.throws(()=>reopened.consume(x.context.proof,x.context.receipt,
   x.context.pem,x.context.trust,x.context.expected),/consumed/);
 }finally{reopened.close();}
});
test("v201 independent two-signature nonce snapshot history is anchored",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issue");
 w.add("b".repeat(64),"consume");
 const r=verifySnapshotHistory(w.history,w.trust,w.pin);
 assert.equal(r.sequence,2);assert.equal(r.latestSnapshot,"b".repeat(64));
 assert.equal(r.authorization,"DENY");
});
test("v201 signed latest snapshot matches the v200 register state",t=>{
 const x=setup(t),w=witnesses();
 w.add(x.db.snapshot(),"issued");
 x.db.consume(x.context.proof,x.context.receipt,x.context.pem,x.context.trust,x.context.expected);
 w.add(x.db.snapshot(),"consumed");
 assert.equal(auditLatestNonceSnapshot(x.db,w.history,w.trust,w.pin).authorization,"DENY");
});
test("v201 externally pinned older snapshot refuses an advanced local state",t=>{
 const x=setup(t),w=witnesses();
 w.add(x.db.snapshot(),"issued");
 x.db.consume(x.context.proof,x.context.receipt,x.context.pem,x.context.trust,x.context.expected);
 assert.throws(()=>auditLatestNonceSnapshot(x.db,w.history,w.trust,w.pin),/external nonce snapshot mismatch/);
});
test("v201 rejects truncated signed snapshot history against external latest pin",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued");
 w.add("b".repeat(64),"consumed");
 w.history.entries.pop();
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/external latest snapshot anchor mismatch/);
});
test("v201 rejects changed attested snapshot with original signature",()=>{
 const w=witnesses(),e=w.add("a".repeat(64),"issued");
 e.snapshot="b".repeat(64);
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/snapshot signature mismatch/);
});
test("v201 rejects altered predecessor link",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued");const e=w.add("b".repeat(64),"consumed");
 e.previous="0".repeat(64);
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/succession gap/);
});
test("v201 rejects repeated event identifiers even with two valid signatures",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"same");
 w.add("b".repeat(64),"same");
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/event replay/);
});
test("v201 requires two separate signing identities",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued",[0]);
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/two independent/);
});
test("v201 rejects duplicate witness keys under distinct labels",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued");
 w.trust.witnesses[2].publicKeyPem=w.trust.witnesses[1].publicKeyPem;
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/duplicate public key/);
});
test("v201 rejects same-epoch key replacement by unexpected witness",()=>{
 const w=witnesses(),e=w.add("a".repeat(64),"issued");
 e.signatures[1].witnessId="auditor2";
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/snapshot signature mismatch/);
});
test("v201 refuses forged independently pinned genesis",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued");
 w.pin.genesisDigest="0".repeat(64);
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/external genesis mismatch/);
});
test("v201 rejects externally pinned alternate latest head",()=>{
 const w=witnesses();
 w.add("a".repeat(64),"issued");
 w.pin.latest.digest="0".repeat(64);
 assert.throws(()=>verifySnapshotHistory(w.history,w.trust,w.pin),/external latest snapshot anchor mismatch/);
});
