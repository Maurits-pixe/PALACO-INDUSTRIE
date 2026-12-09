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
