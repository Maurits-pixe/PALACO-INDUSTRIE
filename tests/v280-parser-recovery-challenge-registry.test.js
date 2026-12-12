"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const {spawn}=require("node:child_process");
const {once}=require("node:events");
const {open}=require("../security/v280-parser-recovery-challenge-registry");
const {payload}=require("../security/v280-parser-recovery-attestation");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-recovery-ledger-")),file=path.join(dir,"registry.sqlite"),handles=[];
 t.after(()=>{for(const h of handles)h.close();fs.rmSync(dir,{recursive:true,force:true});});
 const connect=()=>{const h=open(file);handles.push(h);return h;};
 const h=connect(),keys=[crypto.generateKeyPairSync("ed25519"),crypto.generateKeyPairSync("ed25519")];
 const pin=k=>hash(k.publicKey.export({type:"spki",format:"der"})),pins=keys.map(pin);
 const context={registryDigest:hash("registry"),checkpointDigest:hash("checkpoint"),historyHeadDigest:hash("history")};
 const sign=(r,ks=keys)=>ks.map(k=>({publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}),fingerprint:pin(k),signature:crypto.sign(null,payload(r),k.privateKey).toString("base64")}));
 const issue=()=>h.issue(context,...pins,300000).expected;
 const edit=(sql,...args)=>{const db=new DatabaseSync(file);try{return db.prepare(sql).run(...args);}finally{db.close();}};
 return {file,h,connect,keys,pins,context,sign,issue,edit};
}
test("recovery issuance creates unique frozen 256-bit challenges",t=>{
 const f=fixture(t),a=f.h.issue(f.context,...f.pins),b=f.issue();
 assert.match(a.expected.recoveryChallenge,/^[a-f0-9]{64}$/);assert.notEqual(a.expected.recoveryChallenge,b.recoveryChallenge);
 assert.equal(a.expiresMs-a.issuedMs,60000);assert.ok(Object.isFrozen(a));assert.ok(Object.isFrozen(a.expected));assert.equal(a.authorization,"DENY");
});
test("consumption binds signed claim and preserves denial flags",t=>{
 const f=fixture(t),r=f.issue(),v=f.h.consume(r,f.sign(r));
 assert.equal(v.claimDigest,hash(payload(r)));assert.equal(v.witnessSignaturesChecked,2);
 assert.equal(v.localRecoveryChallengeConsumptionVerified,true);assert.equal(v.localRecoveryChallengeWindowVerified,true);
 for(const k of ["databaseRollbackProtectionVerified","recoveryExecutionAllowed","executionAllowed","releaseAllowed","replayProtectionVerified"])assert.equal(v[k],false);
 assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
});
test("same connection rejects replay",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r);f.h.consume(r,w);
 assert.throws(()=>f.h.consume(r,w),/DENY: recovery challenge already consumed/);
});
test("consumed challenge stays consumed across reopen",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r);f.h.consume(r,w);f.h.close();
 assert.throws(()=>f.connect().consume(r,w),/DENY: recovery challenge already consumed/);
});
test("unconsumed challenge survives reopen",t=>{
 const f=fixture(t),r=f.issue();f.h.close();assert.equal(f.connect().consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("second connection cannot replay committed consumption",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r),other=f.connect();f.h.consume(r,w);
 assert.throws(()=>other.consume(r,w),/DENY: recovery challenge already consumed/);
});
test("invalid signature rolls back and genuine retry succeeds",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r),b=Buffer.from(w[0].signature,"base64");b[0]^=1;w[0].signature=b.toString("base64");
 assert.throws(()=>f.h.consume(r,w),/DENY: recovery signature mismatch/);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("unknown recovery challenge denied",t=>{
 const f=fixture(t),r={...f.issue(),recoveryChallenge:hash("unknown")};
 assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: unknown recovery challenge/);
});
for(const k of ["registryDigest","checkpointDigest","historyHeadDigest"])test("resigned changed "+k+" denied without consumption",t=>{
 const f=fixture(t),r=f.issue(),bad={...r,[k]:hash("other")};
 assert.throws(()=>f.h.consume(bad,f.sign(bad)),/DENY: recovery binding mismatch/);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("alternate genuine witness denied without consumption",t=>{
 const f=fixture(t),r=f.issue(),k=crypto.generateKeyPairSync("ed25519");
 assert.throws(()=>f.h.consume(r,f.sign(r,[f.keys[0],k])),/DENY: recovery witness pin mismatch/);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("duplicate issuance pins denied",t=>{
 const f=fixture(t);assert.throws(()=>f.h.issue(f.context,f.pins[0],f.pins[0]),/DENY: distinct recovery pins required/);
});
test("invalid lifetime bounds denied",t=>{
 const f=fixture(t);for(const n of [0,-1,300001,1.5,NaN])assert.throws(()=>f.h.issue(f.context,...f.pins,n),/DENY: invalid recovery challenge lifetime/);
});
for(const mode of ["expired","future","oversized"])test("invalid stored time window denied: "+mode,t=>{
 const f=fixture(t),r=f.issue(),n=Date.now(),times=mode==="expired"?[n-2000,n-1000]:mode==="future"?[n+100000,n+200000]:[n-1000,n+400000];
 f.edit("UPDATE parser_recovery_challenges_v280 SET issued_ms=?,expires_ms=? WHERE challenge=?",...times,r.recoveryChallenge);
 assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: recovery challenge outside validity window/);
});
test("accessor context rejected without invocation",t=>{
 const f=fixture(t),c={...f.context};let reads=0;Object.defineProperty(c,"registryDigest",{enumerable:true,get(){reads++;return f.context.registryDigest;}});
 assert.throws(()=>f.h.issue(c,...f.pins),/DENY: invalid recovery registry record/);assert.equal(reads,0);
});
test("closed registry rejects operations",t=>{
 const f=fixture(t),r=f.issue();f.h.close();assert.throws(()=>f.issue(),/DENY: recovery registry closed/);assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: recovery registry closed/);
});
test("nonpersistent paths denied",()=>{for(const p of ["",":memory:","file:test",null])assert.throws(()=>open(p),/DENY: persistent recovery database required/);});
test("two processes racing one recovery challenge have one committed winner",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),data={module:require.resolve("../security/v280-parser-recovery-challenge-registry"),file:f.file,record:r,witnesses:f.sign(r)};
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{result={ok:true,digest:h.consume(d.record,d.witnesses).claimDigest};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 function child(){const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});return {p,ready:once(p,"message"),exit:once(p,"exit")};}
 const a=child(),b=child();assert.deepEqual((await Promise.all([a.ready,b.ready])).map(args=>args[0]),[{ready:true},{ready:true}]);
 const result=Promise.all([once(a.p,"message"),once(b.p,"message")]);a.p.send("go");b.p.send("go");
 const outcomes=(await result).map(x=>x[0]);assert.equal(outcomes.filter(x=>x.ok).length,1);assert.equal(outcomes.find(x=>x.ok).digest,hash(payload(r)));
 assert.match(outcomes.find(x=>!x.ok).error,/DENY: recovery challenge already consumed/);
 assert.deepEqual(await Promise.all([a.exit,b.exit]),[[0,null],[0,null]]);
});

function crashWorker(t,code,data){
 const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});
 t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});
 return {p,message:once(p,"message").then(args=>args[0]),exit:once(p,"exit")};
}
test("process killed before SQLite commit leaves recovery challenge consumable",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),digest=hash(payload(r));
 const code=`
 const {DatabaseSync}=require("node:sqlite"),d=JSON.parse(process.env.PALACO_INPUT),db=new DatabaseSync(d.file);
 db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; BEGIN IMMEDIATE");
 const changes=db.prepare("UPDATE parser_recovery_challenges_v280 SET consumed_ms=?,claim_digest=? WHERE challenge=? AND consumed_ms IS NULL").run(Date.now(),d.digest,d.challenge).changes;
 process.send({changes});setInterval(()=>{},1000);
 `;
 const w=crashWorker(t,code,{file:f.file,digest,challenge:r.recoveryChallenge});
 assert.deepEqual(await w.message,{changes:1});w.p.kill("SIGKILL");assert.deepEqual(await w.exit,[null,"SIGKILL"]);
 f.h.close();const h=f.connect();assert.equal(h.consume(r,f.sign(r)).claimDigest,digest);
});
test("process killed after actual recovery consumption commit cannot replay",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),witnesses=f.sign(r),digest=hash(payload(r));
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 const result=h.consume(d.record,d.witnesses);
 process.send({digest:result.claimDigest});setInterval(()=>{},1000);
 `;
 const w=crashWorker(t,code,{module:require.resolve("../security/v280-parser-recovery-challenge-registry"),file:f.file,record:r,witnesses});
 assert.deepEqual(await w.message,{digest});w.p.kill("SIGKILL");assert.deepEqual(await w.exit,[null,"SIGKILL"]);
 f.h.close();assert.throws(()=>f.connect().consume(r,witnesses),/DENY: recovery challenge already consumed/);
});

const {inspect:inspectRecoveryCheckpoint}=require("../security/v280-parser-recovery-challenge-checkpoint");
const state=f=>inspectRecoveryCheckpoint(f.file);
test("anchored recovery consumption binds independently inspected pre and post checkpoints",t=>{
 const f=fixture(t),r=f.issue(),before=state(f),v=f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest),after=state(f);
 assert.equal(v.previousCheckpointDigest,before.checkpointDigest);assert.equal(v.nextCheckpointDigest,after.checkpointDigest);
 assert.equal(v.transactionCheckpointBindingVerified,true);assert.notEqual(after.checkpointDigest,before.checkpointDigest);
 assert.equal(after.rowsChecked,before.rowsChecked);assert.equal(after.consumedChallenges,before.consumedChallenges+1);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
});
test("anchored recovery denies stale pin after another issuance",t=>{
 const f=fixture(t),r=f.issue(),pin=state(f).checkpointDigest;f.issue();const before=state(f);
 assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),pin),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.deepEqual(state(f),before);assert.equal(f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("anchored recovery denies stale pin after another consumption",t=>{
 const f=fixture(t),a=f.issue(),b=f.issue(),pin=state(f).checkpointDigest,other=f.connect();
 const v=other.consumeAnchored(a,f.sign(a),pin),before=state(f);
 assert.throws(()=>f.h.consumeAnchored(b,f.sign(b),pin),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.deepEqual(state(f),before);assert.equal(f.h.consumeAnchored(b,f.sign(b),v.nextCheckpointDigest).transactionCheckpointBindingVerified,true);
});
test("anchored recovery signature failure rolls back checkpoint state",t=>{
 const f=fixture(t),r=f.issue(),before=state(f),w=f.sign(r),b=Buffer.from(w[1].signature,"base64");b[0]^=1;w[1].signature=b.toString("base64");
 assert.throws(()=>f.h.consumeAnchored(r,w,before.checkpointDigest),/DENY: recovery signature mismatch/);
 assert.deepEqual(state(f),before);assert.equal(f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("malformed anchored recovery pin denied without consumption",t=>{
 const f=fixture(t),r=f.issue(),before=state(f);
 for(const pin of [null,undefined,"BAD","A".repeat(64)])assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),pin),/DENY: invalid recovery registry digest/);
 assert.deepEqual(state(f),before);
});
test("anchored recovery checkpoint continuity survives registry reopen",t=>{
 const f=fixture(t),r=f.issue(),before=state(f),v=f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest);f.h.close();
 const h=f.connect();assert.equal(state(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>h.consumeAnchored(r,f.sign(r),before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.throws(()=>h.consumeAnchored(r,f.sign(r),v.nextCheckpointDigest),/DENY: recovery challenge already consumed/);
});
test("legacy recovery consumption does not claim checkpoint binding",t=>{
 const f=fixture(t),r=f.issue(),v=f.h.consume(r,f.sign(r));
 for(const k of ["previousCheckpointDigest","nextCheckpointDigest","transactionCheckpointBindingVerified"])assert.equal(Object.hasOwn(v,k),false);
});
test("two processes consuming distinct challenges against one checkpoint have one winner",{timeout:30000},async t=>{
 const f=fixture(t),a=f.issue(),b=f.issue(),before=state(f),module=require.resolve("../security/v280-parser-recovery-challenge-registry");
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{const v=h.consumeAnchored(d.record,d.witnesses,d.pin);result={ok:true,previous:v.previousCheckpointDigest,next:v.nextCheckpointDigest};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 function child(record){const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify({module,file:f.file,record,witnesses:f.sign(record),pin:before.checkpointDigest})}});t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});return {p,ready:once(p,"message").then(x=>x[0]),exit:once(p,"exit")};}
 const x=child(a),y=child(b);assert.deepEqual(await Promise.all([x.ready,y.ready]),[{ready:true},{ready:true}]);
 const pending=Promise.all([once(x.p,"message"),once(y.p,"message")]);x.p.send("go");y.p.send("go");
 const outcomes=(await pending).map(z=>z[0]),after=state(f);assert.equal(outcomes.filter(z=>z.ok).length,1);
 const winner=outcomes.find(z=>z.ok);assert.equal(winner.previous,before.checkpointDigest);assert.equal(winner.next,after.checkpointDigest);
 assert.match(outcomes.find(z=>!z.ok).error,/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.equal(after.consumedChallenges,before.consumedChallenges+1);assert.equal(after.rowsChecked,before.rowsChecked);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
});

const {openStrict}=require("../security/v280-parser-recovery-challenge-registry");
function strictRecovery(t,f){const h=openStrict(f.file);t.after(()=>h.close());return h;}
test("strict recovery handle denies both unanchored writer methods",t=>{
 const f=fixture(t),r=f.issue(),h=strictRecovery(t,f),before=state(f);
 assert.throws(()=>h.issue(f.context,...f.pins),/DENY: anchored recovery writer required/);
 assert.throws(()=>h.consume(r,f.sign(r)),/DENY: anchored recovery writer required/);
 assert.deepEqual(state(f),before);
});
test("strict anchored recovery issuance and consumption preserve checkpoint succession",t=>{
 const f=fixture(t),h=strictRecovery(t,f),before=state(f),a=h.issueAnchored(f.context,...f.pins,before.checkpointDigest,300000),mid=state(f);
 assert.equal(a.previousCheckpointDigest,before.checkpointDigest);assert.equal(a.nextCheckpointDigest,mid.checkpointDigest);
 assert.equal(a.transactionCheckpointBindingVerified,true);assert.equal(mid.rowsChecked,before.rowsChecked+1);assert.equal(mid.consumedChallenges,before.consumedChallenges);
 assert.equal(a.authorization,"DENY");assert.equal(a.executionAllowed,false);assert.equal(a.releaseAllowed,false);
 const v=h.consumeAnchored(a.expected,f.sign(a.expected),a.nextCheckpointDigest);
 assert.equal(v.previousCheckpointDigest,a.nextCheckpointDigest);assert.equal(v.nextCheckpointDigest,state(f).checkpointDigest);
});
test("strict anchored issuance rejects stale checkpoint after issuance",t=>{
 const f=fixture(t),h=strictRecovery(t,f),before=state(f);f.issue();const current=state(f);
 assert.throws(()=>h.issueAnchored(f.context,...f.pins,before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.deepEqual(state(f),current);
});
test("strict anchored issuance rejects stale checkpoint after consumption",t=>{
 const f=fixture(t),r=f.issue(),h=strictRecovery(t,f),before=state(f);f.h.consume(r,f.sign(r));const current=state(f);
 assert.throws(()=>h.issueAnchored(f.context,...f.pins,before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.deepEqual(state(f),current);
});
test("strict anchored issuance rejects malformed pins and lifetimes without mutation",t=>{
 const f=fixture(t),h=strictRecovery(t,f),before=state(f);
 for(const p of [null,undefined,"BAD","A".repeat(64)])assert.throws(()=>h.issueAnchored(f.context,...f.pins,p),/DENY: invalid recovery registry digest/);
 for(const ttl of [0,-1,300001,1.5,NaN])assert.throws(()=>h.issueAnchored(f.context,...f.pins,before.checkpointDigest,ttl),/DENY: invalid recovery challenge lifetime/);
 assert.deepEqual(state(f),before);
});
test("strict recovery mode remains handle scoped",t=>{
 const f=fixture(t),h=strictRecovery(t,f);f.issue();assert.equal(state(f).rowsChecked,1);
 assert.throws(()=>h.issue(f.context,...f.pins),/DENY: anchored recovery writer required/);
});
test("strict anchored recovery issuance survives close and reopen",t=>{
 const f=fixture(t),h=strictRecovery(t,f),a=h.issueAnchored(f.context,...f.pins,state(f).checkpointDigest,300000);h.close();
 const next=strictRecovery(t,f);assert.equal(state(f).checkpointDigest,a.nextCheckpointDigest);
 assert.equal(next.consumeAnchored(a.expected,f.sign(a.expected),a.nextCheckpointDigest).transactionCheckpointBindingVerified,true);
});
test("two strict recovery processes issuing from one checkpoint have one winner",{timeout:30000},async t=>{
 const f=fixture(t),before=state(f),data={module:require.resolve("../security/v280-parser-recovery-challenge-registry"),file:f.file,context:f.context,pins:f.pins,pin:before.checkpointDigest};
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).openStrict(d.file);
 process.once("message",()=>{let result;try{const v=h.issueAnchored(d.context,...d.pins,d.pin,300000);result={ok:true,previous:v.previousCheckpointDigest,next:v.nextCheckpointDigest};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 function child(){const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});return {p,ready:once(p,"message").then(x=>x[0]),exit:once(p,"exit")};}
 const x=child(),y=child();assert.deepEqual(await Promise.all([x.ready,y.ready]),[{ready:true},{ready:true}]);
 const pending=Promise.all([once(x.p,"message"),once(y.p,"message")]);x.p.send("go");y.p.send("go");
 const outcomes=(await pending).map(z=>z[0]),after=state(f);assert.equal(outcomes.filter(z=>z.ok).length,1);
 const winner=outcomes.find(z=>z.ok);assert.equal(winner.previous,before.checkpointDigest);assert.equal(winner.next,after.checkpointDigest);
 assert.match(outcomes.find(z=>!z.ok).error,/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.equal(after.rowsChecked,before.rowsChecked+1);assert.equal(after.consumedChallenges,before.consumedChallenges);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
});

test("persistent recovery policy activation binds current checkpoint and preserves denial",t=>{
 const f=fixture(t),before=state(f),v=f.h.activateAnchoredPolicy(before.checkpointDigest);
 assert.equal(v.persistentAnchoredWriterRequired,true);assert.equal(v.activationCheckpointDigest,before.checkpointDigest);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
 assert.equal(v.externalAnchorIndependentlyAuthenticated,false);assert.equal(v.databaseRollbackProtectionVerified,false);assert.ok(Object.isFrozen(v));
});
test("stale recovery policy activation leaves legacy writing available",t=>{
 const f=fixture(t),before=state(f);f.issue();
 assert.throws(()=>f.h.activateAnchoredPolicy(before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.doesNotThrow(()=>f.issue());
});
test("malformed recovery policy activation pin denied without activating",t=>{
 const f=fixture(t);assert.throws(()=>f.h.activateAnchoredPolicy("INVALID"),/DENY: invalid recovery registry digest/);
 assert.doesNotThrow(()=>f.issue());
});
test("activation blocks unanchored writes on previously opened recovery handles",t=>{
 const f=fixture(t),r=f.issue(),old=f.connect();f.h.activateAnchoredPolicy(state(f).checkpointDigest);
 for(const h of [old,f.h]){
  assert.throws(()=>h.issue(f.context,...f.pins),/DENY: persistent anchored recovery writer required/);
  assert.throws(()=>h.consume(r,f.sign(r)),/DENY: persistent anchored recovery writer required/);
 }
 assert.equal(old.consumeAnchored(r,f.sign(r),state(f).checkpointDigest).transactionCheckpointBindingVerified,true);
});
test("persistent recovery policy survives reopen and permits anchored writes",t=>{
 const f=fixture(t);f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();const h=f.connect();
 assert.throws(()=>h.issue(f.context,...f.pins),/DENY: persistent anchored recovery writer required/);
 const a=h.issueAnchored(f.context,...f.pins,state(f).checkpointDigest,300000);
 assert.throws(()=>h.consume(a.expected,f.sign(a.expected)),/DENY: persistent anchored recovery writer required/);
 assert.equal(h.consumeAnchored(a.expected,f.sign(a.expected),a.nextCheckpointDigest).transactionCheckpointBindingVerified,true);
});
test("second persistent recovery policy activation denied",t=>{
 const f=fixture(t),pin=state(f).checkpointDigest;f.h.activateAnchoredPolicy(pin);
 assert.throws(()=>f.connect().activateAnchoredPolicy(pin),/DENY: persistent recovery writer policy already active/);
});
for(const [kind,sql] of [
 ["UPDATE","UPDATE parser_recovery_writer_policy_v280 SET activation_checkpoint=? WHERE id=1"],
 ["DELETE","DELETE FROM parser_recovery_writer_policy_v280 WHERE activation_checkpoint=?"],
 ["REPLACE","INSERT OR REPLACE INTO parser_recovery_writer_policy_v280(id,activation_checkpoint) VALUES(1,?)"],
 ["UPSERT","INSERT INTO parser_recovery_writer_policy_v280(id,activation_checkpoint) VALUES(1,?) ON CONFLICT(id) DO UPDATE SET activation_checkpoint=excluded.activation_checkpoint"]
]){
 test("persistent recovery policy rejects ordinary "+kind,t=>{
  const f=fixture(t),pin=state(f).checkpointDigest;f.h.activateAnchoredPolicy(pin);
  assert.throws(()=>f.edit(sql,pin),/DENY: immutable recovery writer policy/);
  assert.throws(()=>f.issue(),/DENY: persistent anchored recovery writer required/);
 });
}
test("two processes activating persistent recovery policy have one winner",{timeout:30000},async t=>{
 const f=fixture(t),pin=state(f).checkpointDigest,data={module:require.resolve("../security/v280-parser-recovery-challenge-registry"),file:f.file,pin};
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{result={ok:true,pin:h.activateAnchoredPolicy(d.pin).activationCheckpointDigest};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 function child(){const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});return {p,ready:once(p,"message").then(x=>x[0]),exit:once(p,"exit")};}
 const x=child(),y=child();assert.deepEqual(await Promise.all([x.ready,y.ready]),[{ready:true},{ready:true}]);
 const pending=Promise.all([once(x.p,"message"),once(y.p,"message")]);x.p.send("go");y.p.send("go");
 const outcomes=(await pending).map(z=>z[0]);assert.equal(outcomes.filter(z=>z.ok).length,1);assert.equal(outcomes.find(z=>z.ok).pin,pin);
 assert.match(outcomes.find(z=>!z.ok).error,/DENY: persistent recovery writer policy already active/);
 assert.deepEqual(await Promise.all([x.exit,y.exit]),[[0,null],[0,null]]);
 assert.throws(()=>f.issue(),/DENY: persistent anchored recovery writer required/);
});
test("preactivation recovery process observes persistent policy on next write",{timeout:30000},async t=>{
 const f=fixture(t),data={module:require.resolve("../security/v280-parser-recovery-challenge-registry"),file:f.file,context:f.context,pins:f.pins};
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{h.issue(d.context,...d.pins);result={ok:true};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 const w=crashWorker(t,code,data);assert.deepEqual(await w.message,{ready:true});
 f.h.activateAnchoredPolicy(state(f).checkpointDigest);const pending=once(w.p,"message");w.p.send("go");const [v]=await pending;
 assert.equal(v.ok,false);assert.match(v.error,/DENY: persistent anchored recovery writer required/);
 assert.deepEqual(await w.exit,[0,null]);assert.equal(state(f).rowsChecked,0);
});

const {DOMAIN:RECOVERY_CHECKPOINT_DOMAIN,audit:auditRecoveryCheckpoint}=require("../security/v280-parser-recovery-challenge-checkpoint");
test("active recovery policy uses independently calculated domain separated checkpoint",t=>{
 const f=fixture(t);f.issue();const before=state(f),v=f.h.activateAnchoredPolicy(before.checkpointDigest),after=state(f);
 const expected=hash(JSON.stringify([RECOVERY_CHECKPOINT_DOMAIN,"ACTIVE_WRITER_POLICY/1",before.checkpointDigest,before.checkpointDigest]));
 assert.equal(after.checkpointDigest,expected);assert.equal(v.previousCheckpointDigest,before.checkpointDigest);assert.equal(v.nextCheckpointDigest,expected);
 assert.equal(v.transactionCheckpointBindingVerified,true);assert.equal(after.persistentAnchoredWriterRequired,true);assert.equal(after.activationCheckpointDigest,before.checkpointDigest);
 assert.equal(after.rowsChecked,before.rowsChecked);assert.equal(after.consumedChallenges,before.consumedChallenges);
 assert.notEqual(expected,before.checkpointDigest);
});
test("preactivation checkpoint denied for both anchored writer methods",t=>{
 const f=fixture(t),r=f.issue(),before=state(f);f.h.activateAnchoredPolicy(before.checkpointDigest);const current=state(f);
 assert.throws(()=>f.h.issueAnchored(f.context,...f.pins,before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest),/DENY: recovery transaction checkpoint anchor mismatch/);
 assert.deepEqual(state(f),current);
});
test("removed policy row detected against independently retained active checkpoint",t=>{
 const f=fixture(t);f.issue();const before=state(f),v=f.h.activateAnchoredPolicy(before.checkpointDigest);
 f.edit("DROP TRIGGER parser_recovery_policy_no_delete_v280");
 f.edit("DELETE FROM parser_recovery_writer_policy_v280 WHERE id=1");
 assert.deepEqual(state(f),before);
 assert.throws(()=>auditRecoveryCheckpoint(f.file,v.nextCheckpointDigest),/DENY: recovery checkpoint anchor mismatch/);
});
test("replaced activation anchor detected against retained active checkpoint",t=>{
 const f=fixture(t),before=state(f),v=f.h.activateAnchoredPolicy(before.checkpointDigest);
 f.edit("DROP TRIGGER parser_recovery_policy_no_update_v280");
 f.edit("UPDATE parser_recovery_writer_policy_v280 SET activation_checkpoint=? WHERE id=1",hash("replacement"));
 assert.throws(()=>auditRecoveryCheckpoint(f.file,v.nextCheckpointDigest),/DENY: recovery checkpoint anchor mismatch/);
});
test("removed policy table detected against retained active checkpoint",t=>{
 const f=fixture(t),before=state(f),v=f.h.activateAnchoredPolicy(before.checkpointDigest);
 f.edit("DROP TABLE parser_recovery_writer_policy_v280");
 assert.deepEqual(state(f),before);
 assert.throws(()=>auditRecoveryCheckpoint(f.file,v.nextCheckpointDigest),/DENY: recovery checkpoint anchor mismatch/);
});
test("malformed active policy anchor rejected by checkpoint inspection",t=>{
 const f=fixture(t);f.h.activateAnchoredPolicy(state(f).checkpointDigest);
 f.edit("DROP TRIGGER parser_recovery_policy_no_update_v280");
 f.edit("UPDATE parser_recovery_writer_policy_v280 SET activation_checkpoint=? WHERE id=1","z".repeat(64));
 assert.throws(()=>state(f),/DENY: invalid recovery checkpoint digest/);
});
test("active policy binding survives subsequent anchored issuance and consumption",t=>{
 const f=fixture(t),v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);
 const a=f.h.issueAnchored(f.context,...f.pins,v.nextCheckpointDigest,300000);
 const b=f.h.consumeAnchored(a.expected,f.sign(a.expected),a.nextCheckpointDigest);
 const result=auditRecoveryCheckpoint(f.file,b.nextCheckpointDigest);
 assert.equal(result.persistentAnchoredWriterRequired,true);assert.equal(result.activationCheckpointDigest,v.activationCheckpointDigest);
 assert.equal(result.exactCheckpointMatch,true);assert.equal(result.authorization,"DENY");assert.equal(result.consumedChallenges,1);
});

const schemaDenied=/DENY: protected recovery writer schema mismatch/;
for(const suffix of ["update","delete","replace"]){
 test("missing recovery policy "+suffix+" trigger denies both anchored and legacy writes",t=>{
  const f=fixture(t),r=f.issue(),before=state(f);
  f.edit("DROP TRIGGER parser_recovery_policy_no_"+suffix+"_v280");
  assert.throws(()=>f.issue(),schemaDenied);
  assert.throws(()=>f.h.consume(r,f.sign(r)),schemaDenied);
  assert.throws(()=>f.h.issueAnchored(f.context,...f.pins,before.checkpointDigest),schemaDenied);
  assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest),schemaDenied);
  assert.throws(()=>f.h.activateAnchoredPolicy(before.checkpointDigest),schemaDenied);
  assert.deepEqual(state(f),before);
 });
}
for(const [label,sql] of [
 ["challenge index","CREATE INDEX unexpected_recovery_idx ON parser_recovery_challenges_v280(issued_ms)"],
 ["policy index","CREATE INDEX unexpected_policy_idx ON parser_recovery_writer_policy_v280(activation_checkpoint)"],
 ["challenge trigger","CREATE TRIGGER unexpected_recovery_trigger AFTER INSERT ON parser_recovery_challenges_v280 BEGIN SELECT 1; END"],
 ["policy trigger","CREATE TRIGGER unexpected_policy_trigger AFTER INSERT ON parser_recovery_writer_policy_v280 BEGIN SELECT 1; END"]
]){
 test("unexpected recovery "+label+" denies mutation without changing checkpoint",t=>{
  const f=fixture(t),r=f.issue(),before=state(f);f.edit(sql);
  assert.throws(()=>f.h.issueAnchored(f.context,...f.pins,before.checkpointDigest),schemaDenied);
  assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),before.checkpointDigest),schemaDenied);
  assert.throws(()=>f.h.activateAnchoredPolicy(before.checkpointDigest),schemaDenied);
  assert.deepEqual(state(f),before);
 });
}
test("same-name weakened recovery trigger rejected by exact SQL comparison",t=>{
 const f=fixture(t),before=state(f);
 f.edit("DROP TRIGGER parser_recovery_policy_no_update_v280");
 f.edit("CREATE TRIGGER parser_recovery_policy_no_update_v280 BEFORE UPDATE ON parser_recovery_writer_policy_v280 BEGIN SELECT 1; END");
 assert.throws(()=>f.h.activateAnchoredPolicy(before.checkpointDigest),schemaDenied);
 assert.deepEqual(state(f),before);
});
test("added challenge column rejected before anchored mutation",t=>{
 const f=fixture(t),before=state(f);f.edit("ALTER TABLE parser_recovery_challenges_v280 ADD COLUMN unexpected TEXT");
 assert.throws(()=>f.h.issueAnchored(f.context,...f.pins,before.checkpointDigest),schemaDenied);
 assert.deepEqual(state(f),before);
});
test("added policy column rejected before activation",t=>{
 const f=fixture(t),before=state(f);f.edit("ALTER TABLE parser_recovery_writer_policy_v280 ADD COLUMN unexpected TEXT");
 assert.throws(()=>f.h.activateAnchoredPolicy(before.checkpointDigest),schemaDenied);
 assert.deepEqual(state(f),before);
});
test("active recovery policy cannot bypass schema gate with correct checkpoint",t=>{
 const f=fixture(t),r=f.issue(),v=f.h.activateAnchoredPolicy(state(f).checkpointDigest),before=state(f);
 f.edit("DROP TRIGGER parser_recovery_policy_no_replace_v280");
 assert.throws(()=>f.h.consumeAnchored(r,f.sign(r),v.nextCheckpointDigest),schemaDenied);
 assert.throws(()=>f.h.issueAnchored(f.context,...f.pins,v.nextCheckpointDigest),schemaDenied);
 assert.deepEqual(state(f),before);
});
test("unrelated application schema does not interfere with protected recovery writes",t=>{
 const f=fixture(t),before=state(f);f.edit("CREATE TABLE unrelated_application(id INTEGER PRIMARY KEY)");
 f.edit("CREATE INDEX unrelated_application_idx ON unrelated_application(id)");
 const a=f.h.issueAnchored(f.context,...f.pins,before.checkpointDigest,300000);
 assert.equal(a.nextCheckpointDigest,state(f).checkpointDigest);
});

function schemaObjects(f){
 const db=new DatabaseSync(f.file,{readOnly:true});
 try{return db.prepare("SELECT name,type,tbl_name,sql FROM main.sqlite_schema ORDER BY name").all();}finally{db.close();}
}
for(const suffix of ["update","delete","replace"]){
 test("reopening refuses missing recovery "+suffix+" trigger without repair",t=>{
  const f=fixture(t);f.issue();f.h.close();f.edit("DROP TRIGGER parser_recovery_policy_no_"+suffix+"_v280");
  const before=schemaObjects(f),checkpoint=state(f);
  assert.throws(()=>open(f.file),schemaDenied);assert.throws(()=>openStrict(f.file),schemaDenied);
  assert.deepEqual(schemaObjects(f),before);assert.deepEqual(state(f),checkpoint);
 });
}
for(const table of ["parser_recovery_challenges_v280","parser_recovery_writer_policy_v280"]){
 test("reopening refuses missing protected table "+table+" without repair",t=>{
  const f=fixture(t);f.issue();f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
  f.edit("DROP TABLE "+table);const before=schemaObjects(f);
  assert.throws(()=>open(f.file),schemaDenied);assert.throws(()=>openStrict(f.file),schemaDenied);
  assert.deepEqual(schemaObjects(f),before);
 });
}
test("reopening rejects unexpected protected index without removing evidence",t=>{
 const f=fixture(t);f.h.close();f.edit("CREATE INDEX recovery_foreign_idx ON parser_recovery_challenges_v280(issued_ms)");
 const before=schemaObjects(f);assert.throws(()=>open(f.file),schemaDenied);assert.throws(()=>openStrict(f.file),schemaDenied);
 assert.deepEqual(schemaObjects(f),before);
});
test("reopening intact active recovery registry preserves checkpoint and policy",t=>{
 const f=fixture(t);f.issue();const v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
 const h=f.connect();assert.equal(state(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>h.issue(f.context,...f.pins),/DENY: persistent anchored recovery writer required/);
 const a=h.issueAnchored(f.context,...f.pins,v.nextCheckpointDigest);assert.equal(a.nextCheckpointDigest,state(f).checkpointDigest);
});
test("bootstrap beside unrelated application schema preserves existing data",t=>{
 const f=fixture(t),file=f.file+".new";const db=new DatabaseSync(file);
 try{db.exec("CREATE TABLE unrelated_application(id INTEGER PRIMARY KEY); INSERT INTO unrelated_application VALUES(42)");}finally{db.close();}
 const h=open(file);try{const check=new DatabaseSync(file,{readOnly:true});try{assert.equal(check.prepare("SELECT id FROM unrelated_application").get().id,42);}finally{check.close();}
 assert.equal(inspectRecoveryCheckpoint(file).rowsChecked,0);}finally{h.close();}
});

const {reopenAnchored}=require("../security/v280-parser-recovery-challenge-registry");
test("anchored recovery reopen denies absent file without creating it",t=>{
 const f=fixture(t),missing=f.file+".missing";
 assert.throws(()=>reopenAnchored(missing,hash("external anchor")),/DENY: existing anchored recovery registry required/);
 assert.equal(fs.existsSync(missing),false);
});
test("anchored recovery reopen rejects a directory",t=>{
 const f=fixture(t);
 assert.throws(()=>reopenAnchored(path.dirname(f.file),hash("external anchor")),/DENY: existing anchored recovery registry required/);
});
test("anchored recovery reopen rejects empty database without bootstrapping",t=>{
 const f=fixture(t),file=f.file+".empty",db=new DatabaseSync(file);db.close();
 assert.throws(()=>reopenAnchored(file,hash("external anchor")),/DENY: existing anchored recovery schema required/);
 assert.deepEqual(schemaObjects({file}),[]);
});
test("anchored recovery reopen rejects complete protected schema deletion without repair",t=>{
 const f=fixture(t);f.issue();const v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
 f.edit("DROP TABLE parser_recovery_challenges_v280");f.edit("DROP TABLE parser_recovery_writer_policy_v280");
 const before=schemaObjects(f);assert.deepEqual(before,[]);
 assert.throws(()=>reopenAnchored(f.file,v.nextCheckpointDigest),/DENY: existing anchored recovery schema required/);
 assert.deepEqual(schemaObjects(f),before);
});
test("anchored recovery reopen denies matching inactive checkpoint",t=>{
 const f=fixture(t);f.issue();const before=state(f);f.h.close();
 assert.throws(()=>reopenAnchored(f.file,before.checkpointDigest),/DENY: active persistent recovery writer policy required/);
 assert.deepEqual(state(f),before);
});
test("anchored recovery reopen denies wrong active checkpoint without changing logical state",t=>{
 const f=fixture(t);f.h.activateAnchoredPolicy(state(f).checkpointDigest);const before=state(f);f.h.close();
 assert.throws(()=>reopenAnchored(f.file,hash("wrong external checkpoint")),/DENY: recovery reopen checkpoint anchor mismatch/);
 assert.deepEqual(state(f),before);
});
test("anchored recovery reopen rejects malformed pins before file creation",t=>{
 const f=fixture(t),missing=f.file+".bad";
 for(const pin of [null,undefined,"BAD","A".repeat(64)])assert.throws(()=>reopenAnchored(missing,pin),/DENY: invalid recovery registry digest/);
 assert.equal(fs.existsSync(missing),false);
});
test("anchored recovery reopen denies historical active database copy against newer checkpoint",t=>{
 const f=fixture(t),v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
 const historical=f.file+".historical";fs.copyFileSync(f.file,historical);
 assert.equal(inspectRecoveryCheckpoint(historical).checkpointDigest,v.nextCheckpointDigest);
 const h=f.connect(),a=h.issueAnchored(f.context,...f.pins,v.nextCheckpointDigest,300000);h.close();
 assert.throws(()=>reopenAnchored(historical,a.nextCheckpointDigest),/DENY: recovery reopen checkpoint anchor mismatch/);
 assert.equal(inspectRecoveryCheckpoint(historical).checkpointDigest,v.nextCheckpointDigest);
});
test("anchored recovery reopen returns strict handle for exact active state",t=>{
 const f=fixture(t),r=f.issue(),v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
 const h=reopenAnchored(f.file,v.nextCheckpointDigest);t.after(()=>h.close());
 assert.throws(()=>h.issue(f.context,...f.pins),/DENY: anchored recovery writer required/);
 assert.throws(()=>h.consume(r,f.sign(r)),/DENY: anchored recovery writer required/);
 const c=h.consumeAnchored(r,f.sign(r),v.nextCheckpointDigest);
 const a=h.issueAnchored(f.context,...f.pins,c.nextCheckpointDigest,300000);
 assert.equal(a.nextCheckpointDigest,state(f).checkpointDigest);assert.equal(a.authorization,"DENY");
});
test("anchored recovery reopen denies missing trigger even with matching active digest",t=>{
 const f=fixture(t),v=f.h.activateAnchoredPolicy(state(f).checkpointDigest);f.h.close();
 f.edit("DROP TRIGGER parser_recovery_policy_no_replace_v280");const before=schemaObjects(f);
 assert.equal(state(f).checkpointDigest,v.nextCheckpointDigest);
 assert.throws(()=>reopenAnchored(f.file,v.nextCheckpointDigest),schemaDenied);
 assert.deepEqual(schemaObjects(f),before);
});
