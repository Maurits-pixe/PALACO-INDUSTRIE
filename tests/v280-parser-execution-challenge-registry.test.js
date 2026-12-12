"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const {open}=require("../security/v280-parser-execution-challenge-registry");
const {payload}=require("../security/v280-parser-execution-attestation");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
const fields=["parserDigest","configurationDigest","manifestDigest","adapterEvidenceDigest","convergenceDigest","environmentDigest"];
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-challenge-")),file=path.join(dir,"registry.sqlite"),handles=[];
 t.after(()=>{for(const h of handles)h.close();fs.rmSync(dir,{recursive:true,force:true});});
 const connect=()=>{const h=open(file);handles.push(h);return h;};
 const registry=connect(),keys=crypto.generateKeyPairSync("ed25519");
 const pem=keys.publicKey.export({type:"spki",format:"pem"}),pin=hash(keys.publicKey.export({type:"spki",format:"der"}));
 const context=Object.fromEntries(fields.map(k=>[k,hash(k)]));
 const sign=r=>crypto.sign(null,payload(r),keys.privateKey).toString("base64");
 const issue=()=>registry.issue(context,pin,300000).expected;
 const consume=(r,h=registry)=>h.consume(r,pem,sign(r));
 function edit(sql,...args){const db=new DatabaseSync(file);try{db.prepare(sql).run(...args);}finally{db.close();}}
 return {file,registry,connect,keys,pem,pin,context,sign,issue,consume,edit};
}
test("challenge registry issues unique frozen context-bound challenges",t=>{
 const f=fixture(t),a=f.registry.issue(f.context,f.pin),b=f.registry.issue(f.context,f.pin);
 assert.match(a.expected.challenge,/^[a-f0-9]{64}$/);assert.notEqual(a.expected.challenge,b.expected.challenge);
 assert.equal(a.expiresMs-a.issuedMs,60000);
 assert.ok(Object.isFrozen(a));assert.ok(Object.isFrozen(a.expected));
 for(const k of fields)assert.equal(a.expected[k],f.context[k]);
});
test("valid consumption preserves explicit execution denial and trust limits",t=>{
 const f=fixture(t),v=f.consume(f.issue());
 assert.equal(v.verdict,"LOCALLY_CONSUMED_SIGNED_EXECUTION_CLAIM_ONLY");
 assert.equal(v.localChallengeConsumptionVerified,true);assert.equal(v.localChallengeWindowVerified,true);
 for(const k of ["databaseRollbackProtectionVerified","challengeFreshnessVerified","replayProtectionVerified","parserExecutionIndependentlyVerified","environmentIndependentlyVerified","externalAnchorIndependentlyAuthenticated","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
});
test("same connection rejects replay",t=>{
 const f=fixture(t),r=f.issue();f.consume(r);assert.throws(()=>f.consume(r),/DENY: execution challenge already consumed/);
});
test("consumption survives database close and reopen",t=>{
 const f=fixture(t),r=f.issue();f.consume(r);f.registry.close();
 assert.throws(()=>f.consume(r,f.connect()),/DENY: execution challenge already consumed/);
});
test("unconsumed challenge survives database close and reopen",t=>{
 const f=fixture(t),r=f.issue();f.registry.close();
 assert.equal(f.consume(r,f.connect()).localChallengeConsumptionVerified,true);
});
test("separate connections observe committed consumption",t=>{
 const f=fixture(t),r=f.issue(),other=f.connect();f.consume(r,other);
 assert.throws(()=>f.consume(r),/DENY: execution challenge already consumed/);
});
test("bad signature rolls back without consuming challenge",t=>{
 const f=fixture(t),r=f.issue(),sig=Buffer.from(f.sign(r),"base64");sig[0]^=1;
 assert.throws(()=>f.registry.consume(r,f.pem,sig.toString("base64")),/DENY: execution witness signature mismatch/);
 assert.equal(f.consume(r).localChallengeConsumptionVerified,true);
});
test("unknown signed challenge rejected",t=>{
 const f=fixture(t),r={...f.issue(),challenge:hash("unissued")};
 assert.throws(()=>f.consume(r),/DENY: unknown execution challenge/);
});
for(const k of fields)test("resigned mismatched "+k+" does not consume issued challenge",t=>{
 const f=fixture(t),r=f.issue();
 assert.throws(()=>f.consume({...r,[k]:hash("other "+k)}),/DENY: execution attestation binding mismatch/);
 assert.equal(f.consume(r).localChallengeConsumptionVerified,true);
});
test("alternate valid witness rejected without consuming challenge",t=>{
 const f=fixture(t),r=f.issue(),other=crypto.generateKeyPairSync("ed25519");
 const pem=other.publicKey.export({type:"spki",format:"pem"}),sig=crypto.sign(null,payload(r),other.privateKey).toString("base64");
 assert.throws(()=>f.registry.consume(r,pem,sig),/DENY: execution witness anchor mismatch/);
 assert.equal(f.consume(r).localChallengeConsumptionVerified,true);
});
test("expired challenge rejected deterministically",t=>{
 const f=fixture(t),r=f.issue();
 f.edit("UPDATE parser_execution_challenges_v280 SET issued_ms=1,expires_ms=2 WHERE challenge=?",r.challenge);
 assert.throws(()=>f.consume(r),/DENY: execution challenge outside validity window/);
});
test("future issued challenge rejected deterministically",t=>{
 const f=fixture(t),r=f.issue(),future=Date.now()+3600000;
 f.edit("UPDATE parser_execution_challenges_v280 SET issued_ms=?,expires_ms=? WHERE challenge=?",future,future+60000,r.challenge);
 assert.throws(()=>f.consume(r),/DENY: execution challenge outside validity window/);
});
test("invalid challenge lifetimes rejected",t=>{
 const f=fixture(t);for(const n of [0,-1,300001,1.5,NaN,Infinity,"60000"])assert.throws(()=>f.registry.issue(f.context,f.pin,n),/DENY: invalid challenge lifetime/);
});
test("in-memory database and URI paths rejected",()=>{
 for(const p of ["",":memory:","file::memory:"])assert.throws(()=>open(p),/DENY: persistent challenge database required/);
});
test("closed registry rejects issue and consume",t=>{
 const f=fixture(t),r=f.issue();f.registry.close();f.registry.close();
 assert.throws(()=>f.issue(),/DENY: challenge registry closed/);
 assert.throws(()=>f.consume(r),/DENY: challenge registry closed/);
});
test("challenge record accessor rejected without invocation",t=>{
 const f=fixture(t),r=f.issue(),sig=f.sign(r),copy={...r};let reads=0;
 Object.defineProperty(copy,"challenge",{enumerable:true,get(){reads++;return r.challenge;}});
 assert.throws(()=>f.registry.consume(copy,f.pem,sig),/DENY: invalid challenge registry record/);
 assert.equal(reads,0);assert.equal(f.consume(r).localChallengeConsumptionVerified,true);
});

const {spawn}=require("node:child_process");
const {once}=require("node:events");
const registryModule=require.resolve("../security/v280-parser-execution-challenge-registry");
function worker(t,code,data){
 const child=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","pipe","ipc"],env:{...process.env,PALACO_TEST_INPUT:JSON.stringify(data)}});
 let stderr="";child.stderr.on("data",b=>{stderr+=b;});
 const exit=once(child,"exit");
 // Register rejection handler immediately, even if a startup message fails.
 exit.catch(()=>{});
 t.after(async()=>{if(child.exitCode===null&&child.signalCode===null)child.kill("SIGKILL");await exit.catch(()=>{});});
 function message(){
  return new Promise((resolve,reject)=>{
   const timer=setTimeout(()=>finish(new Error("worker message timeout: "+stderr)),10000);
   const onMessage=m=>finish(null,m),onExit=(c,s)=>finish(new Error("worker exited before message: "+c+"/"+s+" "+stderr)),onError=e=>finish(e);
   function finish(e,m){clearTimeout(timer);child.off("message",onMessage);child.off("exit",onExit);child.off("error",onError);if(e)reject(e);else resolve(m);}
   child.once("message",onMessage);child.once("exit",onExit);child.once("error",onError);
   if(child.exitCode!==null||child.signalCode!==null)onExit(child.exitCode,child.signalCode);
  });
 }
 return {child,exit,message};
}
const consumeWorkerCode=`
const d=JSON.parse(process.env.PALACO_TEST_INPUT);
const r=require(d.module).open(d.file);
process.once("message",()=>{
 let result;
 try{const v=r.consume(d.record,d.pem,d.signature);result={ok:true,digest:v.attestationDigest,authorization:v.authorization};}
 catch(e){result={ok:false,error:e.message};}
 r.close();process.send(result,()=>process.disconnect());
});
process.send({ready:true});
`;
function workerInput(f,r){return {module:registryModule,file:f.file,record:r,pem:f.pem,signature:f.sign(r)};}
test("separate processes race on one issued challenge with exactly one committed winner",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),data=workerInput(f,r);
 const a=worker(t,consumeWorkerCode,data),b=worker(t,consumeWorkerCode,data);
 assert.deepEqual(await Promise.all([a.message(),b.message()]),[{ready:true},{ready:true}]);
 const results=Promise.all([a.message(),b.message()]);a.child.send("consume");b.child.send("consume");
 const values=await results;
 assert.equal(values.filter(v=>v.ok).length,1);
 assert.equal(values.find(v=>v.ok).authorization,"DENY");
 assert.match(values.find(v=>!v.ok).error,/DENY: execution challenge already consumed/);
 assert.deepEqual(await Promise.all([a.exit,b.exit]),[[0,null],[0,null]]);
 assert.throws(()=>f.consume(r),/DENY: execution challenge already consumed/);
});
test("abrupt process death rolls back uncommitted challenge consumption",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue();
 const w=worker(t,`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),db=new(require("node:sqlite").DatabaseSync)(d.file);
 db.exec("BEGIN IMMEDIATE");
 const result=db.prepare("UPDATE parser_execution_challenges_v280 SET consumed_ms=?,attestation_digest=? WHERE challenge=?").run(Date.now(),"0".repeat(64),d.record.challenge);
 process.send({changes:result.changes});process.on("message",()=>{});
 `,workerInput(f,r));
 assert.deepEqual(await w.message(),{changes:1});w.child.kill("SIGKILL");
 const [,signal]=await w.exit;assert.equal(signal,"SIGKILL");
 f.registry.close();assert.equal(f.consume(r,f.connect()).localChallengeConsumptionVerified,true);
});
test("abrupt process death after committed consumption preserves replay denial",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue();
 const w=worker(t,`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),r=require(d.module).open(d.file);
 const v=r.consume(d.record,d.pem,d.signature);
 process.send({committed:v.localChallengeConsumptionVerified});process.on("message",()=>{});
 `,workerInput(f,r));
 assert.deepEqual(await w.message(),{committed:true});w.child.kill("SIGKILL");
 const [,signal]=await w.exit;assert.equal(signal,"SIGKILL");
 f.registry.close();assert.throws(()=>f.consume(r,f.connect()),/DENY: execution challenge already consumed/);
});

const {inspect:inspectCheckpoint}=require("../security/v280-parser-execution-challenge-checkpoint");
function checkpoint(f){return inspectCheckpoint(f.file);}
function anchored(f,r,pin=checkpoint(f).checkpointDigest,h=f.registry){return h.consumeAnchored(r,f.pem,f.sign(r),pin);}
test("anchored consumption binds independently inspected pre and post checkpoints",t=>{
 const f=fixture(t),r=f.issue(),before=checkpoint(f),v=anchored(f,r,before.checkpointDigest),after=checkpoint(f);
 assert.equal(v.previousCheckpointDigest,before.checkpointDigest);assert.equal(v.nextCheckpointDigest,after.checkpointDigest);
 assert.equal(v.transactionCheckpointBindingVerified,true);assert.notEqual(v.previousCheckpointDigest,v.nextCheckpointDigest);
 assert.equal(after.rowsChecked,before.rowsChecked);assert.equal(after.consumedChallenges,before.consumedChallenges+1);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
 assert.equal(v.databaseRollbackProtectionVerified,false);
});
test("stale checkpoint after issuance denies without consuming target",t=>{
 const f=fixture(t),r=f.issue(),before=checkpoint(f);f.issue();const current=checkpoint(f);
 assert.throws(()=>anchored(f,r,before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),current);
 assert.equal(anchored(f,r,current.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("stale checkpoint after competing consumption denies even for different challenge",t=>{
 const f=fixture(t),a=f.issue(),b=f.issue(),before=checkpoint(f),other=f.connect();
 anchored(f,a,before.checkpointDigest,other);const current=checkpoint(f);
 assert.throws(()=>anchored(f,b,before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),current);assert.equal(anchored(f,b,current.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("invalid anchored signature rolls back without changing checkpoint",t=>{
 const f=fixture(t),r=f.issue(),before=checkpoint(f),sig=Buffer.from(f.sign(r),"base64");sig[0]^=1;
 assert.throws(()=>f.registry.consumeAnchored(r,f.pem,sig.toString("base64"),before.checkpointDigest),/DENY: execution witness signature mismatch/);
 assert.deepEqual(checkpoint(f),before);assert.equal(anchored(f,r,before.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("anchored consumption rejects invalid external pin without state change",t=>{
 const f=fixture(t),r=f.issue(),before=checkpoint(f);
 for(const p of [null,undefined,"INVALID","A".repeat(64)])assert.throws(()=>f.registry.consumeAnchored(r,f.pem,f.sign(r),p),/DENY: invalid challenge registry digest/);
 assert.deepEqual(checkpoint(f),before);
});
test("anchored committed receipt survives registry close and reopen",t=>{
 const f=fixture(t),r=f.issue(),before=checkpoint(f),v=anchored(f,r,before.checkpointDigest);
 f.registry.close();const h=f.connect();assert.equal(checkpoint(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>anchored(f,r,before.checkpointDigest,h),/DENY: transaction checkpoint anchor mismatch/);
 assert.throws(()=>anchored(f,r,v.nextCheckpointDigest,h),/DENY: execution challenge already consumed/);
});
test("legacy unanchored consumption does not claim checkpoint binding",t=>{
 const f=fixture(t),v=f.consume(f.issue());
 assert.equal(Object.hasOwn(v,"transactionCheckpointBindingVerified"),false);
 assert.equal(Object.hasOwn(v,"previousCheckpointDigest"),false);
});
test("two processes consuming distinct challenges from same checkpoint have exactly one winner",{timeout:30000},async t=>{
 const f=fixture(t),a=f.issue(),b=f.issue(),before=checkpoint(f);
 const code=`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),r=require(d.module).open(d.file);
 process.once("message",()=>{
 let result;try{const v=r.consumeAnchored(d.record,d.pem,d.signature,d.pin);result={ok:true,previous:v.previousCheckpointDigest,next:v.nextCheckpointDigest};}
 catch(e){result={ok:false,error:e.message};}
 r.close();process.send(result,()=>process.disconnect());
 });process.send({ready:true});
 `;
 const x=worker(t,code,{...workerInput(f,a),pin:before.checkpointDigest}),y=worker(t,code,{...workerInput(f,b),pin:before.checkpointDigest});
 assert.deepEqual(await Promise.all([x.message(),y.message()]),[{ready:true},{ready:true}]);
 const pending=Promise.all([x.message(),y.message()]);x.child.send("consume");y.child.send("consume");const results=await pending;
 assert.equal(results.filter(v=>v.ok).length,1);const winner=results.find(v=>v.ok),loser=results.find(v=>!v.ok);
 assert.match(loser.error,/DENY: transaction checkpoint anchor mismatch/);
 const after=checkpoint(f);assert.equal(after.consumedChallenges,1);assert.equal(winner.previous,before.checkpointDigest);assert.equal(winner.next,after.checkpointDigest);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
 const remaining=results[0].ok?b:a;assert.equal(anchored(f,remaining,after.checkpointDigest).transactionCheckpointBindingVerified,true);
});

const {openStrict}=require("../security/v280-parser-execution-challenge-registry");
function strictHandle(t,f){const h=openStrict(f.file);t.after(()=>h.close());return h;}
test("strict writer denies legacy issue and consume without modifying state",t=>{
 const f=fixture(t),r=f.issue(),h=strictHandle(t,f),before=checkpoint(f);
 assert.throws(()=>h.issue(f.context,f.pin),/DENY: anchored writer required/);
 assert.throws(()=>h.consume(r,f.pem,f.sign(r)),/DENY: anchored writer required/);
 assert.deepEqual(checkpoint(f),before);
});
test("strict writer anchors issuance and subsequent consumption to consecutive checkpoints",t=>{
 const f=fixture(t),h=strictHandle(t,f),before=checkpoint(f);
 const a=h.issueAnchored(f.context,f.pin,before.checkpointDigest,300000),middle=checkpoint(f);
 assert.equal(a.previousCheckpointDigest,before.checkpointDigest);assert.equal(a.nextCheckpointDigest,middle.checkpointDigest);
 assert.equal(a.transactionCheckpointBindingVerified,true);assert.equal(a.authorization,"DENY");assert.equal(a.executionAllowed,false);assert.equal(a.releaseAllowed,false);
 assert.equal(middle.rowsChecked,before.rowsChecked+1);assert.equal(middle.consumedChallenges,before.consumedChallenges);
 const b=anchored(f,a.expected,a.nextCheckpointDigest,h);
 assert.equal(b.previousCheckpointDigest,a.nextCheckpointDigest);assert.equal(b.nextCheckpointDigest,checkpoint(f).checkpointDigest);
});
test("anchored issuance rejects stale checkpoint after competing issuance",t=>{
 const f=fixture(t),h=strictHandle(t,f),before=checkpoint(f);f.issue();const current=checkpoint(f);
 assert.throws(()=>h.issueAnchored(f.context,f.pin,before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),current);
 assert.equal(h.issueAnchored(f.context,f.pin,current.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("anchored issuance rejects stale checkpoint after competing consumption",t=>{
 const f=fixture(t),r=f.issue(),h=strictHandle(t,f),before=checkpoint(f);f.consume(r);const current=checkpoint(f);
 assert.throws(()=>h.issueAnchored(f.context,f.pin,before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),current);
});
test("anchored issuance rejects malformed pins and lifetimes without state change",t=>{
 const f=fixture(t),h=strictHandle(t,f),before=checkpoint(f);
 for(const p of [null,undefined,"INVALID","A".repeat(64)])assert.throws(()=>h.issueAnchored(f.context,f.pin,p),/DENY: invalid challenge registry digest/);
 for(const ttl of [0,-1,300001,1.5,NaN])assert.throws(()=>h.issueAnchored(f.context,f.pin,before.checkpointDigest,ttl),/DENY: invalid challenge lifetime/);
 assert.deepEqual(checkpoint(f),before);
});
test("strict mode remains handle scoped and does not claim database wide policy",t=>{
 const f=fixture(t),h=strictHandle(t,f);f.issue();
 assert.throws(()=>h.issue(f.context,f.pin),/DENY: anchored writer required/);
 assert.equal(checkpoint(f).rowsChecked,1);
});
test("strict anchored issuance survives close and reopen",t=>{
 const f=fixture(t),h=strictHandle(t,f),a=h.issueAnchored(f.context,f.pin,checkpoint(f).checkpointDigest,300000);
 h.close();const next=strictHandle(t,f);assert.equal(checkpoint(f).checkpointDigest,a.nextCheckpointDigest);
 assert.equal(anchored(f,a.expected,a.nextCheckpointDigest,next).transactionCheckpointBindingVerified,true);
});
test("two processes issuing from one checkpoint have exactly one committed issuance",{timeout:30000},async t=>{
 const f=fixture(t),before=checkpoint(f);
 const code=`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),r=require(d.module).openStrict(d.file);
 process.once("message",()=>{
 let result;try{const v=r.issueAnchored(d.context,d.witnessPin,d.pin,300000);result={ok:true,previous:v.previousCheckpointDigest,next:v.nextCheckpointDigest};}
 catch(e){result={ok:false,error:e.message};}
 r.close();process.send(result,()=>process.disconnect());
 });process.send({ready:true});
 `;
 const data={module:registryModule,file:f.file,context:f.context,witnessPin:f.pin,pin:before.checkpointDigest};
 const x=worker(t,code,data),y=worker(t,code,data);
 assert.deepEqual(await Promise.all([x.message(),y.message()]),[{ready:true},{ready:true}]);
 const pending=Promise.all([x.message(),y.message()]);x.child.send("issue");y.child.send("issue");const results=await pending;
 assert.equal(results.filter(v=>v.ok).length,1);const winner=results.find(v=>v.ok),loser=results.find(v=>!v.ok);
 assert.match(loser.error,/DENY: transaction checkpoint anchor mismatch/);
 const after=checkpoint(f);assert.equal(after.rowsChecked,before.rowsChecked+1);assert.equal(after.consumedChallenges,before.consumedChallenges);
 assert.equal(winner.previous,before.checkpointDigest);assert.equal(winner.next,after.checkpointDigest);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
});

test("persistent policy activation binds current checkpoint and preserves denial",t=>{
 const f=fixture(t),before=checkpoint(f),v=f.registry.activateAnchoredPolicy(before.checkpointDigest);
 assert.equal(v.persistentAnchoredWriterRequired,true);assert.equal(v.activationCheckpointDigest,before.checkpointDigest);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
 assert.ok(Object.isFrozen(v));assert.equal(v.previousCheckpointDigest,before.checkpointDigest);assert.equal(v.nextCheckpointDigest,checkpoint(f).checkpointDigest);assert.notEqual(v.nextCheckpointDigest,before.checkpointDigest);
});
test("persistent policy rejects stale activation without changing writer mode",t=>{
 const f=fixture(t),before=checkpoint(f);f.issue();
 assert.throws(()=>f.registry.activateAnchoredPolicy(before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.doesNotThrow(()=>f.issue());
});
test("persistent policy rejects malformed activation anchor",t=>{
 const f=fixture(t);assert.throws(()=>f.registry.activateAnchoredPolicy("INVALID"),/DENY: invalid challenge registry digest/);
 assert.doesNotThrow(()=>f.issue());
});
test("activation blocks unanchored issuance and consumption on previously opened handles",t=>{
 const f=fixture(t),r=f.issue(),old=f.connect(),before=checkpoint(f);
 f.registry.activateAnchoredPolicy(before.checkpointDigest);
 for(const h of [old,f.registry]){
  assert.throws(()=>h.issue(f.context,f.pin),/DENY: persistent anchored writer required/);
  assert.throws(()=>h.consume(r,f.pem,f.sign(r)),/DENY: persistent anchored writer required/);
 }
 const active=checkpoint(f);assert.equal(active.activationCheckpointDigest,before.checkpointDigest);
 assert.equal(anchored(f,r,active.checkpointDigest,old).transactionCheckpointBindingVerified,true);
});
test("policy survives close and reopen and still permits anchored issuance",t=>{
 const f=fixture(t),before=checkpoint(f),activation=f.registry.activateAnchoredPolicy(before.checkpointDigest);f.registry.close();
 const h=f.connect();assert.throws(()=>h.issue(f.context,f.pin),/DENY: persistent anchored writer required/);
 const a=h.issueAnchored(f.context,f.pin,activation.nextCheckpointDigest,300000);
 assert.equal(a.nextCheckpointDigest,checkpoint(f).checkpointDigest);
 assert.throws(()=>h.consume(a.expected,f.pem,f.sign(a.expected)),/DENY: persistent anchored writer required/);
 assert.equal(anchored(f,a.expected,a.nextCheckpointDigest,h).transactionCheckpointBindingVerified,true);
});
test("second persistent policy activation rejected",t=>{
 const f=fixture(t),pin=checkpoint(f).checkpointDigest;f.registry.activateAnchoredPolicy(pin);
 assert.throws(()=>f.connect().activateAnchoredPolicy(pin),/DENY: persistent writer policy already active/);
});
for(const sql of ["UPDATE parser_execution_writer_policy_v280 SET activation_checkpoint=? WHERE id=1","DELETE FROM parser_execution_writer_policy_v280 WHERE activation_checkpoint=?"]){
 test("ordinary policy "+sql.split(" ")[0]+" rejected by trigger",t=>{
  const f=fixture(t),pin=checkpoint(f).checkpointDigest;f.registry.activateAnchoredPolicy(pin);
  assert.throws(()=>f.edit(sql,pin),/DENY: immutable writer policy/);
  assert.throws(()=>f.issue(),/DENY: persistent anchored writer required/);
 });
}
test("two processes activating persistent policy have one winner",{timeout:30000},async t=>{
 const f=fixture(t),pin=checkpoint(f).checkpointDigest;
 const code=`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),r=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{const v=r.activateAnchoredPolicy(d.pin);result={ok:true,pin:v.activationCheckpointDigest};}
 catch(e){result={ok:false,error:e.message};}r.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 const data={module:registryModule,file:f.file,pin},x=worker(t,code,data),y=worker(t,code,data);
 assert.deepEqual(await Promise.all([x.message(),y.message()]),[{ready:true},{ready:true}]);
 const pending=Promise.all([x.message(),y.message()]);x.child.send("activate");y.child.send("activate");const results=await pending;
 assert.equal(results.filter(v=>v.ok).length,1);assert.equal(results.find(v=>v.ok).pin,pin);
 assert.match(results.find(v=>!v.ok).error,/DENY: persistent writer policy already active/);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
 assert.throws(()=>f.issue(),/DENY: persistent anchored writer required/);
});
test("preactivation process observes persistent policy on next write",{timeout:30000},async t=>{
 const f=fixture(t),pin=checkpoint(f).checkpointDigest;
 const code=`
 const d=JSON.parse(process.env.PALACO_TEST_INPUT),r=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{r.issue(d.context,d.witnessPin);result={ok:true};}
 catch(e){result={ok:false,error:e.message};}r.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 const w=worker(t,code,{module:registryModule,file:f.file,context:f.context,witnessPin:f.pin});
 assert.deepEqual(await w.message(),{ready:true});f.registry.activateAnchoredPolicy(pin);
 const pending=w.message();w.child.send("issue");const result=await pending;
 assert.equal(result.ok,false);assert.match(result.error,/DENY: persistent anchored writer required/);
 assert.deepEqual(await w.exit,[0,null]);assert.equal(checkpoint(f).activationCheckpointDigest,pin);assert.notEqual(checkpoint(f).checkpointDigest,pin);
});

test("active policy checkpoint uses independent domain separated envelope",t=>{
 const f=fixture(t),before=checkpoint(f),v=f.registry.activateAnchoredPolicy(before.checkpointDigest);
 const {DOMAIN}=require("../security/v280-parser-execution-challenge-checkpoint");
 assert.equal(v.nextCheckpointDigest,hash(JSON.stringify([DOMAIN,"ACTIVE_WRITER_POLICY/1",before.checkpointDigest,before.checkpointDigest])));
 assert.equal(checkpoint(f).persistentAnchoredWriterRequired,true);
});
test("preactivation pin cannot authorize anchored write after policy activation",t=>{
 const f=fixture(t),before=checkpoint(f);f.registry.activateAnchoredPolicy(before.checkpointDigest);const current=checkpoint(f);
 assert.throws(()=>f.registry.issueAnchored(f.context,f.pin,before.checkpointDigest),/DENY: transaction checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),current);
});
test("policy removal detected against retained active checkpoint",t=>{
 const f=fixture(t),before=checkpoint(f),v=f.registry.activateAnchoredPolicy(before.checkpointDigest);
 f.edit("DROP TRIGGER parser_execution_writer_policy_no_delete_v280");
 f.edit("DELETE FROM parser_execution_writer_policy_v280");
 assert.equal(checkpoint(f).checkpointDigest,before.checkpointDigest);
 assert.throws(()=>f.registry.issueAnchored(f.context,f.pin,v.nextCheckpointDigest),/DENY: transaction checkpoint anchor mismatch/);
});
test("policy replacement detected against retained active checkpoint",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);
 f.edit("DROP TRIGGER parser_execution_writer_policy_no_update_v280");
 f.edit("UPDATE parser_execution_writer_policy_v280 SET activation_checkpoint=? WHERE id=1",hash("different activation"));
 assert.throws(()=>f.registry.issueAnchored(f.context,f.pin,v.nextCheckpointDigest),/DENY: transaction checkpoint anchor mismatch/);
});

const schemaMutations=[
 ["missing update guard","DROP TRIGGER parser_execution_writer_policy_no_update_v280"],
 ["missing delete guard","DROP TRIGGER parser_execution_writer_policy_no_delete_v280"],
 ["unexpected challenge index","CREATE INDEX unexpected_challenge_idx ON parser_execution_challenges_v280(issued_ms)"],
 ["unexpected policy index","CREATE INDEX unexpected_policy_idx ON parser_execution_writer_policy_v280(activation_checkpoint)"],
 ["unexpected challenge trigger","CREATE TRIGGER unexpected_challenge_trigger AFTER INSERT ON parser_execution_challenges_v280 BEGIN SELECT 1; END"],
 ["unexpected policy trigger","CREATE TRIGGER unexpected_policy_trigger AFTER INSERT ON parser_execution_writer_policy_v280 BEGIN SELECT 1; END"],
 ["altered challenge table","ALTER TABLE parser_execution_challenges_v280 ADD COLUMN extra TEXT"],
 ["altered policy table","ALTER TABLE parser_execution_writer_policy_v280 ADD COLUMN extra TEXT"]
];
for(const [name,sql] of schemaMutations){
 test("protected schema denies "+name+" across all writer methods",t=>{
  const f=fixture(t),r=f.issue(),before=checkpoint(f);
  f.edit(sql);
  assert.throws(()=>f.issue(),/DENY: protected writer schema mismatch/);
  assert.throws(()=>f.consume(r),/DENY: protected writer schema mismatch/);
  assert.throws(()=>f.registry.issueAnchored(f.context,f.pin,before.checkpointDigest),/DENY: protected writer schema mismatch/);
  assert.throws(()=>anchored(f,r,before.checkpointDigest),/DENY: protected writer schema mismatch/);
  assert.throws(()=>f.registry.activateAnchoredPolicy(before.checkpointDigest),/DENY: protected writer schema mismatch/);
  assert.deepEqual(checkpoint(f),before);
 });
}
test("same-name replacement trigger denied even when checkpoint data unchanged",t=>{
 const f=fixture(t),before=checkpoint(f);
 f.edit("DROP TRIGGER parser_execution_writer_policy_no_update_v280");
 f.edit("CREATE TRIGGER parser_execution_writer_policy_no_update_v280 BEFORE UPDATE ON parser_execution_writer_policy_v280 BEGIN SELECT 1; END");
 assert.throws(()=>f.registry.activateAnchoredPolicy(before.checkpointDigest),/DENY: protected writer schema mismatch/);
 assert.deepEqual(checkpoint(f),before);
});
test("schema guard detects changed trigger after persistent activation",t=>{
 const f=fixture(t),r=f.issue(),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest),before=checkpoint(f);
 f.edit("DROP TRIGGER parser_execution_writer_policy_no_delete_v280");
 assert.throws(()=>anchored(f,r,v.nextCheckpointDigest),/DENY: protected writer schema mismatch/);
 assert.deepEqual(checkpoint(f),before);
});
test("unexpected index remains denied after reopening registry",t=>{
 const f=fixture(t),before=checkpoint(f);
 f.edit("CREATE INDEX unexpected_reopen_idx ON parser_execution_challenges_v280(expires_ms)");
 f.registry.close();assert.throws(()=>f.connect(),/DENY: protected writer schema mismatch/);
 assert.deepEqual(checkpoint(f),before);
});
test("unrelated application table does not invalidate protected schema",t=>{
 const f=fixture(t),before=checkpoint(f);
 f.edit("CREATE TABLE unrelated_application_data(id INTEGER PRIMARY KEY)");
 assert.deepEqual(checkpoint(f),before);
 assert.equal(f.registry.issueAnchored(f.context,f.pin,before.checkpointDigest).transactionCheckpointBindingVerified,true);
});

for(const name of ["parser_execution_writer_policy_no_update_v280","parser_execution_writer_policy_no_delete_v280"]){
 test("reopen refuses missing trigger without silently repairing "+name,t=>{
  const f=fixture(t),before=checkpoint(f);f.edit("DROP TRIGGER "+name);f.registry.close();
  assert.throws(()=>open(f.file),/DENY: protected writer schema mismatch/);
  assert.throws(()=>openStrict(f.file),/DENY: protected writer schema mismatch/);
  const db=new DatabaseSync(f.file,{readOnly:true});try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name=?").get(name).n,0);}finally{db.close();}
  assert.deepEqual(checkpoint(f),before);
 });
}
test("reopen refuses missing policy table instead of recreating inactive policy",t=>{
 const f=fixture(t);f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);
 f.edit("DROP TABLE parser_execution_writer_policy_v280");f.registry.close();
 assert.throws(()=>open(f.file),/DENY: protected writer schema mismatch/);
 const db=new DatabaseSync(f.file,{readOnly:true});try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='parser_execution_writer_policy_v280'").get().n,0);}finally{db.close();}
});
test("reopen refuses missing challenge table instead of recreating empty registry",t=>{
 const f=fixture(t);f.issue();f.edit("DROP TABLE parser_execution_challenges_v280");f.registry.close();
 assert.throws(()=>open(f.file),/DENY: protected writer schema mismatch/);
 const db=new DatabaseSync(f.file,{readOnly:true});try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='parser_execution_challenges_v280'").get().n,0);}finally{db.close();}
});
test("fresh bootstrap coexists with unrelated application schema",t=>{
 const f=fixture(t),file=path.join(path.dirname(f.file),"fresh.sqlite"),db=new DatabaseSync(file);
 try{db.exec("CREATE TABLE unrelated_data(id INTEGER PRIMARY KEY)");}finally{db.close();}
 const h=open(file);try{const pin=inspectCheckpoint(file).checkpointDigest;assert.equal(h.issueAnchored(f.context,f.pin,pin).transactionCheckpointBindingVerified,true);}finally{h.close();}
});
test("complete protected schema reopens with active policy intact",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 const h=f.connect();assert.equal(checkpoint(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>h.issue(f.context,f.pin),/DENY: persistent anchored writer required/);
 assert.equal(h.issueAnchored(f.context,f.pin,v.nextCheckpointDigest).transactionCheckpointBindingVerified,true);
});

const {reopenAnchored}=require("../security/v280-parser-execution-challenge-registry");
test("anchored reopen denies missing file without creating database",t=>{
 const f=fixture(t),missing=path.join(path.dirname(f.file),"missing.sqlite"),pin=checkpoint(f).checkpointDigest;
 assert.throws(()=>reopenAnchored(missing,pin),/DENY: existing anchored registry required/);
 assert.equal(fs.existsSync(missing),false);
});
test("anchored reopen rejects directory rather than database file",t=>{
 const f=fixture(t);assert.throws(()=>reopenAnchored(path.dirname(f.file),checkpoint(f).checkpointDigest),/DENY: existing anchored registry required/);
});
test("anchored reopen rejects empty existing database without bootstrapping",t=>{
 const f=fixture(t),file=path.join(path.dirname(f.file),"empty.sqlite"),db=new DatabaseSync(file);db.close();
 assert.throws(()=>reopenAnchored(file,checkpoint(f).checkpointDigest),/DENY: existing anchored schema required/);
 const read=new DatabaseSync(file,{readOnly:true});try{assert.equal(read.prepare("SELECT count(*) AS n FROM sqlite_schema").get().n,0);}finally{read.close();}
});
test("anchored reopen rejects completely removed protected schema",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 f.edit("DROP TABLE parser_execution_writer_policy_v280");f.edit("DROP TABLE parser_execution_challenges_v280");
 assert.throws(()=>reopenAnchored(f.file,v.nextCheckpointDigest),/DENY: existing anchored schema required/);
 const db=new DatabaseSync(f.file,{readOnly:true});try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema").get().n,0);}finally{db.close();}
});
test("anchored reopen rejects matching inactive checkpoint",t=>{
 const f=fixture(t),pin=checkpoint(f).checkpointDigest;f.registry.close();
 assert.throws(()=>reopenAnchored(f.file,pin),/DENY: active persistent writer policy required/);
 assert.equal(checkpoint(f).checkpointDigest,pin);
});
test("anchored reopen rejects incorrect checkpoint without state change",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 const before=checkpoint(f);assert.throws(()=>reopenAnchored(f.file,hash("wrong recovery pin")),/DENY: reopen checkpoint anchor mismatch/);
 assert.deepEqual(checkpoint(f),before);assert.equal(before.checkpointDigest,v.nextCheckpointDigest);
});
test("anchored reopen rejects malformed pin before touching nonexistent path",t=>{
 const f=fixture(t),file=path.join(path.dirname(f.file),"invalid.sqlite");
 for(const pin of [null,undefined,"BAD","A".repeat(64)])assert.throws(()=>reopenAnchored(file,pin),/DENY: invalid challenge registry digest/);
 assert.equal(fs.existsSync(file),false);
});
test("anchored reopen rejects historical active-policy database copy",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 const historical=path.join(path.dirname(f.file),"historical.sqlite");fs.copyFileSync(f.file,historical);
 const h=f.connect(),a=h.issueAnchored(f.context,f.pin,v.nextCheckpointDigest,300000);h.close();
 assert.equal(inspectCheckpoint(historical).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>reopenAnchored(historical,a.nextCheckpointDigest),/DENY: reopen checkpoint anchor mismatch/);
 assert.equal(inspectCheckpoint(historical).checkpointDigest,v.nextCheckpointDigest);
});
test("anchored reopen returns strict handle and preserves active checkpoint continuity",t=>{
 const f=fixture(t),r=f.issue(),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 const h=reopenAnchored(f.file,v.nextCheckpointDigest);try{
  assert.throws(()=>h.issue(f.context,f.pin),/DENY: anchored writer required/);
  assert.throws(()=>h.consume(r,f.pem,f.sign(r)),/DENY: anchored writer required/);
  const a=anchored(f,r,v.nextCheckpointDigest,h);
  assert.equal(a.previousCheckpointDigest,v.nextCheckpointDigest);assert.equal(a.nextCheckpointDigest,checkpoint(f).checkpointDigest);
  assert.equal(a.authorization,"DENY");assert.equal(a.executionAllowed,false);assert.equal(a.releaseAllowed,false);
 }finally{h.close();}
});
test("anchored reopen rejects missing trigger even with matching data digest",t=>{
 const f=fixture(t),v=f.registry.activateAnchoredPolicy(checkpoint(f).checkpointDigest);f.registry.close();
 f.edit("DROP TRIGGER parser_execution_writer_policy_no_delete_v280");
 assert.equal(checkpoint(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>reopenAnchored(f.file,v.nextCheckpointDigest),/DENY: protected writer schema mismatch/);
 const db=new DatabaseSync(f.file,{readOnly:true});try{assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='parser_execution_writer_policy_no_delete_v280'").get().n,0);}finally{db.close();}
});
