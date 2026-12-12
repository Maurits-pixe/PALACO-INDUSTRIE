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
const {open}=require("../security/v280-parser-recovery-ledger-reopening-challenge-registry");
const {payload}=require("../security/v280-parser-recovery-ledger-reopening-attestation");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-reopening-ledger-")),file=path.join(dir,"registry.sqlite"),handles=[];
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
test("reopening issuance creates unique frozen 256-bit challenges",t=>{
 const f=fixture(t),a=f.h.issue(f.context,...f.pins),b=f.issue();
 assert.match(a.expected.reopeningChallenge,/^[a-f0-9]{64}$/);assert.notEqual(a.expected.reopeningChallenge,b.reopeningChallenge);
 assert.equal(a.expiresMs-a.issuedMs,60000);assert.ok(Object.isFrozen(a));assert.ok(Object.isFrozen(a.expected));assert.equal(a.authorization,"DENY");
});
test("consumption binds signed claim and preserves denial flags",t=>{
 const f=fixture(t),r=f.issue(),v=f.h.consume(r,f.sign(r));
 assert.equal(v.claimDigest,hash(payload(r)));assert.equal(v.witnessSignaturesChecked,2);
 assert.equal(v.localReopeningChallengeConsumptionVerified,true);assert.equal(v.localReopeningChallengeWindowVerified,true);
 for(const k of ["databaseRollbackProtectionVerified","reopeningExecutionAllowed","executionAllowed","releaseAllowed","replayProtectionVerified"])assert.equal(v[k],false);
 assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
});
test("same connection rejects replay",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r);f.h.consume(r,w);
 assert.throws(()=>f.h.consume(r,w),/DENY: reopening challenge already consumed/);
});
test("consumed challenge stays consumed across reopen",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r);f.h.consume(r,w);f.h.close();
 assert.throws(()=>f.connect().consume(r,w),/DENY: reopening challenge already consumed/);
});
test("unconsumed challenge survives reopen",t=>{
 const f=fixture(t),r=f.issue();f.h.close();assert.equal(f.connect().consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("second connection cannot replay committed consumption",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r),other=f.connect();f.h.consume(r,w);
 assert.throws(()=>other.consume(r,w),/DENY: reopening challenge already consumed/);
});
test("invalid signature rolls back and genuine retry succeeds",t=>{
 const f=fixture(t),r=f.issue(),w=f.sign(r),b=Buffer.from(w[0].signature,"base64");b[0]^=1;w[0].signature=b.toString("base64");
 assert.throws(()=>f.h.consume(r,w),/DENY: recovery signature mismatch/);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("unknown reopening challenge denied",t=>{
 const f=fixture(t),r={...f.issue(),reopeningChallenge:hash("unknown")};
 assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: unknown reopening challenge/);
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
 const f=fixture(t);assert.throws(()=>f.h.issue(f.context,f.pins[0],f.pins[0]),/DENY: distinct reopening pins required/);
});
test("invalid lifetime bounds denied",t=>{
 const f=fixture(t);for(const n of [0,-1,300001,1.5,NaN])assert.throws(()=>f.h.issue(f.context,...f.pins,n),/DENY: invalid reopening challenge lifetime/);
});
for(const mode of ["expired","future","oversized"])test("invalid stored time window denied: "+mode,t=>{
 const f=fixture(t),r=f.issue(),n=Date.now(),times=mode==="expired"?[n-2000,n-1000]:mode==="future"?[n+100000,n+200000]:[n-1000,n+400000];
 f.edit("UPDATE parser_reopening_challenges_v280 SET issued_ms=?,expires_ms=? WHERE challenge=?",...times,r.reopeningChallenge);
 assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: reopening challenge outside validity window/);
});
test("accessor context rejected without invocation",t=>{
 const f=fixture(t),c={...f.context};let reads=0;Object.defineProperty(c,"registryDigest",{enumerable:true,get(){reads++;return f.context.registryDigest;}});
 assert.throws(()=>f.h.issue(c,...f.pins),/DENY: invalid reopening registry record/);assert.equal(reads,0);
});
test("closed registry rejects operations",t=>{
 const f=fixture(t),r=f.issue();f.h.close();assert.throws(()=>f.issue(),/DENY: reopening registry closed/);assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: reopening registry closed/);
});
test("nonpersistent paths denied",()=>{for(const p of ["",":memory:","file:test",null])assert.throws(()=>open(p),/DENY: persistent reopening database required/);});
test("two processes racing one reopening challenge have one committed winner",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),data={module:require.resolve("../security/v280-parser-recovery-ledger-reopening-challenge-registry"),file:f.file,record:r,witnesses:f.sign(r)};
 const code=`
 const d=JSON.parse(process.env.PALACO_INPUT),h=require(d.module).open(d.file);
 process.once("message",()=>{let result;try{result={ok:true,digest:h.consume(d.record,d.witnesses).claimDigest};}catch(e){result={ok:false,error:e.message};}h.close();process.send(result,()=>process.disconnect());});
 process.send({ready:true});
 `;
 function child(){const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});return {p,ready:once(p,"message"),exit:once(p,"exit")};}
 const a=child(),b=child();assert.deepEqual((await Promise.all([a.ready,b.ready])).map(args=>args[0]),[{ready:true},{ready:true}]);
 const result=Promise.all([once(a.p,"message"),once(b.p,"message")]);a.p.send("go");b.p.send("go");
 const outcomes=(await result).map(x=>x[0]);assert.equal(outcomes.filter(x=>x.ok).length,1);assert.equal(outcomes.find(x=>x.ok).digest,hash(payload(r)));
 assert.match(outcomes.find(x=>!x.ok).error,/DENY: reopening challenge already consumed/);
 assert.deepEqual(await Promise.all([a.exit,b.exit]),[[0,null],[0,null]]);
});

function crashWorker(t,code,data){
 const p=spawn(process.execPath,["-e",code],{stdio:["ignore","ignore","inherit","ipc"],env:{...process.env,PALACO_INPUT:JSON.stringify(data)}});
 t.after(()=>{if(p.exitCode===null&&p.signalCode===null)p.kill("SIGKILL");});
 return {p,message:once(p,"message").then(args=>args[0]),exit:once(p,"exit")};
}
test("process killed before SQLite commit leaves reopening challenge consumable",{timeout:30000},async t=>{
 const f=fixture(t),r=f.issue(),digest=hash(payload(r));
 const code=`
 const {DatabaseSync}=require("node:sqlite"),d=JSON.parse(process.env.PALACO_INPUT),db=new DatabaseSync(d.file);
 db.exec("PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; BEGIN IMMEDIATE");
 const changes=db.prepare("UPDATE parser_reopening_challenges_v280 SET consumed_ms=?,claim_digest=? WHERE challenge=? AND consumed_ms IS NULL").run(Date.now(),d.digest,d.challenge).changes;
 process.send({changes});setInterval(()=>{},1000);
 `;
 const w=crashWorker(t,code,{file:f.file,digest,challenge:r.reopeningChallenge});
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
 const w=crashWorker(t,code,{module:require.resolve("../security/v280-parser-recovery-ledger-reopening-challenge-registry"),file:f.file,record:r,witnesses});
 assert.deepEqual(await w.message,{digest});w.p.kill("SIGKILL");assert.deepEqual(await w.exit,[null,"SIGKILL"]);
 f.h.close();assert.throws(()=>f.connect().consume(r,witnesses),/DENY: reopening challenge already consumed/);
});


test("execution recovery signatures cannot consume reopening challenge",t=>{
 const f=fixture(t),r=f.issue(),{reopeningChallenge,...context}=r;
 const oldPayload=require("../security/v280-parser-recovery-attestation").payload;
 const bytes=oldPayload({...context,recoveryChallenge:reopeningChallenge});
 const witnesses=f.sign(r).map((w,i)=>({...w,signature:crypto.sign(null,bytes,f.keys[i].privateKey).toString("base64")}));
 assert.throws(()=>f.h.consume(r,witnesses),/DENY: recovery signature mismatch/);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
test("stored reopening challenge substitution is denied without consuming original",t=>{
 const f=fixture(t),r=f.issue(),bad={...r,reopeningChallenge:hash("different challenge")};
 f.edit("UPDATE parser_reopening_challenges_v280 SET expected=? WHERE challenge=?",JSON.stringify(bad),r.reopeningChallenge);
 assert.throws(()=>f.h.consume(r,f.sign(r)),/DENY: reopening registry binding mismatch/);
 f.edit("UPDATE parser_reopening_challenges_v280 SET expected=? WHERE challenge=?",JSON.stringify(r),r.reopeningChallenge);
 assert.equal(f.h.consume(r,f.sign(r)).claimDigest,hash(payload(r)));
});
