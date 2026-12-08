"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {fork}=require("node:child_process");
const {ConcurrencyAssurance,genesis}=require("../security/v192-concurrency-assurance");
const FIXTURE=path.join(__dirname,"fixtures","v193-worker.cjs");
const A="a".repeat(64);
function create(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v193-"));
 const file=path.join(dir,"reg.sqlite"),id="v193-race";
 const registry=new ConcurrencyAssurance(file,id);
 registry.bootstrap(genesis(id));
 t.after(()=>{try{registry.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
 return {registry,file,id};
}
function launch(t,file,id,mode){
 const child=fork(FIXTURE,[],{
   env:{...process.env,PALACO_V193_WORKER:JSON.stringify({file,id,mode})},
   stdio:["ignore","ignore","pipe","ipc"]
 });
 t.after(()=>{if(child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");});
 // A startup timeout is an explicit test failure, not a pass by omission.
 function message(expected){
   return new Promise((resolve,reject)=>{
     const timer=setTimeout(()=>{cleanup();reject(Error("worker message timeout: "+expected));},12000);
     function cleanup(){clearTimeout(timer);child.off("message",onMsg);child.off("exit",onExit);child.off("error",onErr);}
     function onMsg(msg){
       if(msg?.type==="FATAL"){cleanup();reject(Error(msg.error));}
       else if(msg?.type===expected){cleanup();resolve(msg);}
     }
     function onExit(code,signal){cleanup();reject(Error("worker ended early: "+code+"/"+signal));}
     function onErr(e){cleanup();reject(e);}
     child.on("message",onMsg);child.on("exit",onExit);child.on("error",onErr);
   });
 }
 return {child,message};
}
async function contenderRound(t,db,file,id,n){
 const anchor=db.head().digest;
 const workers=Array.from({length:n},()=>launch(t,file,id,"race"));
 // Install all READY listeners before any messages or GO commands are sent.
 // Launch() starts children asynchronously, so handshake is deterministic.
 await Promise.all(workers.map(w=>w.message("READY")));
 const outcomes=workers.map(w=>w.message("RESULT"));
 for(let i=0;i<workers.length;i++)
   workers[i].child.send({type:"GO",anchor,requestId:"req-"+db.head().sequence+"-"+i,intentDigest:A});
 const results=await Promise.all(outcomes);
 for(const w of workers)w.child.kill("SIGKILL");
 const wins=results.filter(r=>r.outcome==="WIN");
 assert.equal(wins.length,1,"exactly one CAS winner for the shared authenticated head");
 assert.equal(wins[0].verdict,"INTENT_RECORDED_ONLY");
 assert.equal(results.filter(r=>r.outcome==="DENY").length,n-1);
 assert.ok(results.filter(r=>r.outcome==="DENY").every(r=>/stale external predecessor/.test(r.error)));
 const head=db.head();
 assert.notEqual(head.digest,anchor);
 assert.equal(db.audit(head.digest).sequence,head.sequence);
 return head;
}
test("v193 twelve independent processes consuming one external predecessor yield exactly one winner",async t=>{
 const {registry,file,id}=create(t);
 const head=await contenderRound(t,registry,file,id,12);
 assert.equal(head.sequence,1);
});
test("v193 four consecutive contention rounds preserve a unique total order",async t=>{
 const {registry,file,id}=create(t);
 for(let round=1;round<=4;round++){
   const h=await contenderRound(t,registry,file,id,6);
   assert.equal(h.sequence,round);
 }
 assert.equal(registry.audit(registry.head().digest).sequence,4);
});
test("v193 process killed with uncommitted transaction cannot publish partial intent",async t=>{
 const {registry,file,id}=create(t),anchor=registry.head().digest;
 const worker=launch(t,file,id,"hold");
 await worker.message("HELD");
 const terminated=new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>reject(Error("SIGKILL termination timeout")),12000);
   worker.child.once("exit",(code,signal)=>{clearTimeout(timer);resolve({code,signal});});
 });
 worker.child.kill("SIGKILL");
 const exit=await terminated;
 assert.equal(exit.signal,"SIGKILL");
 assert.equal(registry.head().digest,anchor);
 assert.equal(registry.audit(anchor).sequence,0);
 const accepted=registry.record("after-kill",A,anchor);
 assert.equal(accepted.sequence,1);
 assert.equal(registry.audit(accepted.digest).sequence,1);
});
