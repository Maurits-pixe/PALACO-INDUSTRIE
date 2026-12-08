"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),path=require("node:path");
const {fork}=require("node:child_process");
const {generateKeyPairSync,sign}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {DOMAIN,requestBytes}=require("../security/v205-signed-ipc-broker");
const workerPath=path.join(__dirname,"../security/v205-signed-ipc-broker.js");
let serial=0;
function signed(privateKey,request){
 return {request,signature:sign(null,requestBytes(request),privateKey).toString("base64")};
}
function request(q,operation="inspect",args){
 const body={history:q.history,trust:q.trust,pin:q.pin};
 if(args!==undefined)body.args=args;
 return {domain:DOMAIN,requestId:"req-"+(++serial),operation,body};
}
async function setup(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const key=generateKeyPairSync("ed25519");
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:key.publicKey.export({format:"pem",type:"spki"}).toString()};
 const configFile=path.join(q.dir,"broker-config.json");
 fs.writeFileSync(configFile,JSON.stringify(config),{mode:0o600});
 return {...q,key,configFile};
}
async function start(q,t){
 const child=fork(workerPath,[q.configFile],{stdio:["ignore","ignore","ignore","ipc"]});
 let closed=false;
 const kill=()=>{if(!closed)child.kill("SIGKILL");};
 t.after(kill);
 await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(new Error("broker start timed out")),12000);
  child.once("error",e=>{clearTimeout(timer);reject(e);});
  child.once("exit",(c)=>{if(!closed){clearTimeout(timer);reject(new Error("broker exited "+c));}});
  child.once("message",m=>{clearTimeout(timer);if(m.ready)resolve();else reject(new Error("not ready"));});
 });
 return {child,kill,send(packet){
  return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>reject(new Error("broker reply timed out")),12000);
   child.once("message",m=>{clearTimeout(timer);resolve(m);});
   child.send(packet,e=>{if(e){clearTimeout(timer);reject(e);}});
  });
 }};
}
test("v205 separate broker process replies to authenticated inspect",async t=>{
 const q=await setup(t),b=await start(q,t);
 const r=await b.send(signed(q.key.privateKey,request(q)));
 assert.equal(r.ok,true);assert.equal(r.result.authorization,"DENY");
 assert.equal(r.result.verdict,"PINNED_WRITER_READ_ONLY");
});
test("v205 request ID replays denied even when signature is valid",async t=>{
 const q=await setup(t),b=await start(q,t),p=signed(q.key.privateKey,request(q));
 assert.equal((await b.send(p)).ok,true);
 const replay=await b.send(p);
 assert.equal(replay.ok,false);assert.match(replay.error,/IPC replay rejected/);
});
test("v205 invalid signature never creates an IPC replay receipt",async t=>{
 const q=await setup(t),b=await start(q,t),p=signed(q.key.privateKey,request(q));
 const tampered={...p,signature:"!"};
 assert.match((await b.send(tampered)).error,/signature encoding/);
 assert.equal((await b.send(p)).ok,true);
});
test("v205 rejects forged alternate Ed25519 sender",async t=>{
 const q=await setup(t),b=await start(q,t),attacker=generateKeyPairSync("ed25519");
 const p=signed(attacker.privateKey,request(q));
 const result=await b.send(p);assert.equal(result.ok,false);
 assert.match(result.error,/IPC authentication failed/);
});
test("v205 message body tampering after signing is rejected",async t=>{
 const q=await setup(t),b=await start(q,t),p=signed(q.key.privateKey,request(q));
 p.request.body.pin={...q.pin,registerId:"impostor"};
 const r=await b.send(p);assert.equal(r.ok,false);
 assert.match(r.error,/IPC authentication failed/);
});
test("v205 unsupported raw SQL command never enters writer",async t=>{
 const q=await setup(t),b=await start(q,t),p=request(q);
 p.operation="sql";
 const r=await b.send({request:p,signature:"!"});
 assert.equal(r.ok,false);assert.match(r.error,/unsupported IPC command/);
});
test("v205 signed consume stays PENDING until broker receives signed reconciliation",async t=>{
 const q=await setup(t),b=await start(q,t);
 const consume=await b.send(signed(q.key.privateKey,request(q,"consume",q.args)));
 assert.equal(consume.ok,true);assert.equal(consume.result.authorization,"DENY");
 assert.equal(q.gate.state().status,"PENDING");
 const blocked=await b.send(signed(q.key.privateKey,request(q,"inspect")));
 assert.equal(blocked.ok,true);assert.equal(blocked.result.authorization,"DENY");
 q.add(q.db.snapshot(),consume.result.eventId);
 const r=await b.send(signed(q.key.privateKey,request(q,"reconcile")));
 assert.equal(r.ok,true);assert.equal(r.result.sequence,2);
 assert.equal(q.gate.state().status,"READY");
});
test("v205 second consume denied and request receipt stays burned",async t=>{
 const q=await setup(t),b=await start(q,t);
 const first=await b.send(signed(q.key.privateKey,request(q,"consume",q.args)));
 assert.equal(first.ok,true);
 const attempt=await b.send(signed(q.key.privateKey,request(q,"consume",q.args)));
 assert.equal(attempt.ok,false);
 assert.match(attempt.error,/unresolved publication barrier/);
});
test("v205 signed but denied operation cannot be replayed",async t=>{
 const q=await setup(t),b=await start(q,t);
 const forgedArgs=[...q.args];forgedArgs[1]={...forgedArgs[1],signature:"!"};
 const p=signed(q.key.privateKey,request(q,"consume",forgedArgs));
 const denied=await b.send(p);assert.equal(denied.ok,false);
 assert.match(denied.error,/signature encoding/);
 const second=await b.send(p);
 assert.match(second.error,/IPC replay rejected/);
});
test("v205 replay receipt survives broker process restart",async t=>{
 const q=await setup(t),b=await start(q,t),p=signed(q.key.privateKey,request(q));
 assert.equal((await b.send(p)).ok,true);
 b.kill();
 // A new child can read the durable request ID even after abrupt exit.
 const restarted=await start(q,t);
 assert.match((await restarted.send(p)).error,/IPC replay rejected/);
});
test("v205 broker initialization refuses an incorrect trusted trigger digest",async t=>{
 const q=await setup(t);
 const wrong=JSON.parse(fs.readFileSync(q.configFile,"utf8"));
 wrong.trustedTriggerPin="0".repeat(64);
 const altered=path.join(q.dir,"bad-config.json");fs.writeFileSync(altered,JSON.stringify(wrong));
 const child=fork(workerPath,[altered],{stdio:["ignore","ignore","ignore","ipc"]});
 t.after(()=>child.kill("SIGKILL"));
 const code=await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(new Error("bad broker did not fail")),12000);
  child.once("exit",c=>{clearTimeout(timer);resolve(c);});
  child.once("message",()=>{clearTimeout(timer);reject(new Error("unexpected broker ready"));});
 });
 assert.notEqual(code,0);
});
test("v205 IPC packet must be a strict signed request object",async t=>{
 const q=await setup(t),b=await start(q,t);
 const r=await b.send(null);
 assert.equal(r.ok,false);assert.match(r.error,/invalid IPC packet/);
});
