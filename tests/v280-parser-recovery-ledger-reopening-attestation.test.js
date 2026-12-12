"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {DOMAIN,payload,audit,recover}=require("../security/v280-parser-recovery-ledger-reopening-attestation");
const {open}=require("../security/v280-parser-recovery-challenge-registry");
const {inspect}=require("../security/v280-parser-recovery-challenge-checkpoint");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
const fields=["registryDigest","checkpointDigest","historyHeadDigest","reopeningChallenge"];
function fixture(checkpointDigest=hash("checkpoint")){
 const record={registryDigest:hash("registry"),checkpointDigest,historyHeadDigest:hash("history"),reopeningChallenge:hash("challenge")};
 const keys=[crypto.generateKeyPairSync("ed25519"),crypto.generateKeyPairSync("ed25519")];
 const sign=(r,k)=>({publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}),fingerprint:hash(k.publicKey.export({type:"spki",format:"der"})),signature:crypto.sign(null,payload(r),k.privateKey).toString("base64")});
 const witnesses=keys.map(k=>sign(record,k)),pins=witnesses.map(w=>w.fingerprint);
 return {record,keys,sign,witnesses,pins,check:(r=record,w=witnesses,p=pins)=>audit(record,r,p[0],p[1],w)};
}
test("dual recovery witnesses bind canonical claim and preserve DENY",()=>{
 const f=fixture(),v=f.check();
 assert.equal(v.claimDigest,hash(JSON.stringify([DOMAIN,"RECOVERY_LEDGER_REOPENING_CLAIM",...fields.map(k=>f.record[k])])));
 assert.equal(v.checkpointDigest,f.record.checkpointDigest);assert.equal(v.witnessSignaturesChecked,2);
 assert.equal(v.externalAuthorityIndependentlyAuthenticated,false);assert.equal(v.replayProtectionVerified,false);assert.equal(v.historyIndependentlyVerified,false);assert.equal(v.registryIdentityIndependentlyVerified,false);assert.equal(v.databaseRollbackProtectionVerified,false);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);assert.ok(Object.isFrozen(v));
});
test("canonical claim property order and witness order do not affect digest",()=>{
 const f=fixture(),r=Object.fromEntries(Object.entries(f.record).reverse());
 assert.deepEqual(f.check(r,[...f.witnesses].reverse()),f.check());
});
for(const k of fields)test("resigned recovery claim denies changed "+k,()=>{
 const f=fixture(),r={...f.record,[k]:hash("changed "+k)};
 assert.throws(()=>f.check(r,f.keys.map(key=>f.sign(r,key))),new RegExp("DENY: recovery binding mismatch: "+k));
});
test("duplicate externally supplied recovery pins denied",()=>{
 const f=fixture();assert.throws(()=>f.check(f.record,f.witnesses,[f.pins[0],f.pins[0]]),/DENY: distinct recovery pins required/);
});
test("duplicate recovery witness denied",()=>{
 const f=fixture();assert.throws(()=>f.check(f.record,[f.witnesses[0],f.witnesses[0]]),/DENY: recovery witness pin mismatch/);
});
test("alternate valid witness key denied",()=>{
 const f=fixture(),k=crypto.generateKeyPairSync("ed25519");
 assert.throws(()=>f.check(f.record,[f.witnesses[0],f.sign(f.record,k)]),/DENY: recovery witness pin mismatch/);
});
test("incorrect declared fingerprint denied",()=>{
 const f=fixture();assert.throws(()=>f.check(f.record,[{...f.witnesses[0],fingerprint:f.pins[1]},f.witnesses[1]]),/DENY: recovery witness pin mismatch/);
});
for(const i of [0,1])test("modified signature denied for witness "+i,()=>{
 const f=fixture(),w=f.witnesses.map(x=>({...x})),b=Buffer.from(w[i].signature,"base64");b[0]^=1;w[i].signature=b.toString("base64");
 assert.throws(()=>f.check(f.record,w),/DENY: recovery signature mismatch/);
});
test("wrong key algorithm denied",()=>{
 const f=fixture(),k=crypto.generateKeyPairSync("ec",{namedCurve:"prime256v1"});
 assert.throws(()=>f.check(f.record,[{...f.witnesses[0],publicKeyPem:k.publicKey.export({type:"spki",format:"pem"})},f.witnesses[1]]),/DENY: invalid recovery witness key type/);
});
test("noncanonical signature encoding denied",()=>{
 const f=fixture();assert.throws(()=>f.check(f.record,[{...f.witnesses[0],signature:f.witnesses[0].signature.slice(0,-2)},f.witnesses[1]]),/DENY: invalid recovery signature/);
});
test("wrong witness count denied",()=>{
 const f=fixture();for(const w of [[],[f.witnesses[0]],[...f.witnesses,f.witnesses[0]]])assert.throws(()=>f.check(f.record,w),/DENY: two recovery witnesses required/);
});
test("claim accessor denied without invocation",()=>{
 const f=fixture(),r={...f.record};let reads=0;
 Object.defineProperty(r,"checkpointDigest",{enumerable:true,get(){reads++;return f.record.checkpointDigest;}});
 assert.throws(()=>f.check(r),/DENY: invalid recovery record/);assert.equal(reads,0);
});
test("witness accessor denied without invocation",()=>{
 const f=fixture(),w={...f.witnesses[0]};let reads=0;
 Object.defineProperty(w,"signature",{enumerable:true,get(){reads++;return f.witnesses[0].signature;}});
 assert.throws(()=>f.check(f.record,[w,f.witnesses[1]]),/DENY: invalid recovery record/);assert.equal(reads,0);
});
test("array position accessor denied without invocation",()=>{
 const f=fixture(),w=[...f.witnesses];let reads=0;
 Object.defineProperty(w,"0",{enumerable:true,get(){reads++;return f.witnesses[0];}});
 assert.throws(()=>f.check(f.record,w),/DENY: invalid recovery witness position/);assert.equal(reads,0);
});
function database(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-recovery-")),file=path.join(dir,"registry.sqlite");
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const h=open(file);let pin;try{pin=h.activateAnchoredPolicy(inspect(file).checkpointDigest).nextCheckpointDigest;}finally{h.close();}
 return {dir,file,pin};
}
test("valid dual signed recovery returns strict local registry",t=>{
 const d=database(t),f=fixture(d.pin),v=recover(d.file,f.record,f.record,...f.pins,f.witnesses);
 try{assert.equal(v.evidence.witnessSignaturesChecked,2);assert.equal(v.evidence.authorization,"DENY");
 assert.throws(()=>v.registry.issue({},hash("pin")),/DENY: anchored recovery writer required/);
 assert.equal(inspect(d.file).checkpointDigest,d.pin);}finally{v.registry.close();}
});
test("valid signatures on stale local checkpoint do not permit reopen",t=>{
 const d=database(t),f=fixture(hash("stale"));
 assert.throws(()=>recover(d.file,f.record,f.record,...f.pins,f.witnesses),/DENY: recovery reopen checkpoint anchor mismatch/);
 assert.equal(inspect(d.file).checkpointDigest,d.pin);
});
test("invalid recovery signatures fail before nonexistent database access",t=>{
 const d=database(t),f=fixture(d.pin),missing=path.join(d.dir,"missing.sqlite");
 assert.throws(()=>recover(missing,f.record,f.record,...f.pins,[f.witnesses[0],f.witnesses[0]]),/DENY: recovery witness pin mismatch/);
 assert.equal(fs.existsSync(missing),false);
});

test("execution recovery signatures cannot authorize recovery ledger reopening",()=>{
 const f=fixture(),oldPayload=require("../security/v280-parser-recovery-attestation").payload;
 const {reopeningChallenge,...context}=f.record;
 const oldRecord={...context,recoveryChallenge:reopeningChallenge};
 const witnesses=f.keys.map((k,i)=>({...f.witnesses[i],signature:crypto.sign(null,oldPayload(oldRecord),k.privateKey).toString("base64")}));
 assert.throws(()=>f.check(f.record,witnesses),/DENY: recovery signature mismatch/);
});
test("valid reopening signatures cannot authorize an inactive recovery ledger",t=>{
 const d=database(t),file=path.join(d.dir,"inactive.sqlite"),h=open(file);h.close();
 const f=fixture(inspect(file).checkpointDigest);
 assert.throws(()=>recover(file,f.record,f.record,...f.pins,f.witnesses),/DENY: active persistent recovery writer policy required/);
});
test("valid reopening signatures cannot bypass damaged schema with matching digest",t=>{
 const d=database(t),f=fixture(d.pin),{DatabaseSync}=require("node:sqlite"),db=new DatabaseSync(d.file);
 try{db.exec("DROP TRIGGER parser_recovery_policy_no_replace_v280");}finally{db.close();}
 assert.equal(inspect(d.file).checkpointDigest,d.pin);
 assert.throws(()=>recover(d.file,f.record,f.record,...f.pins,f.witnesses),/DENY: protected recovery writer schema mismatch/);
});
