"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const {DOMAIN,payload,audit}=require("../security/v280-parser-execution-attestation");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
const fields=["parserDigest","configurationDigest","manifestDigest","adapterEvidenceDigest","convergenceDigest","environmentDigest","challenge"];
function fixture(){
 const expected=Object.fromEntries(fields.map(k=>[k,hash(k)])),record={...expected};
 const keys=crypto.generateKeyPairSync("ed25519");
 const pem=keys.publicKey.export({type:"spki",format:"pem"}),pin=hash(keys.publicKey.export({type:"spki",format:"der"}));
 const sign=(r=record)=>crypto.sign(null,payload(r),keys.privateKey).toString("base64");
 return {expected,record,keys,pem,pin,sign,check:()=>audit(expected,record,pem,pin,sign())};
}
test("valid execution claim binds all fields without granting execution authority",()=>{
 const f=fixture(),v=f.check();
 assert.equal(v.verdict,"SIGNED_EXECUTION_ATTESTATION_CLAIM_ONLY");
 assert.equal(v.attestationDigest,hash(payload(f.record)));assert.equal(v.executionWitnessFingerprint,f.pin);
 assert.equal(v.executionWitnessSignaturesChecked,1);assert.equal(v.challengeBindingVerified,true);
 for(const k of ["challengeFreshnessVerified","replayProtectionVerified","parserExecutionIndependentlyVerified","environmentIndependentlyVerified","externalAnchorIndependentlyAuthenticated","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
});
for(const k of fields)test("independently signed wrong "+k+" fails expected binding",()=>{
 const f=fixture();f.record[k]=hash("alternate "+k);
 assert.throws(f.check,new RegExp("DENY: execution attestation binding mismatch: "+k));
});
test("attestation payload is canonical and domain separated",()=>{
 const f=fixture(),expected=Buffer.from(JSON.stringify([DOMAIN,"EXECUTION_CLAIM",...fields.map(k=>f.record[k])]));
 assert.deepEqual(payload(f.record),expected);
 assert.deepEqual(payload(Object.fromEntries(Object.entries(f.record).reverse())),expected);
});
test("wrong witness fingerprint rejects genuine signature",()=>{
 const f=fixture();assert.throws(()=>audit(f.expected,f.record,f.pem,hash("wrong"),f.sign()),/DENY: execution witness anchor mismatch/);
});
test("alternate Ed25519 witness cannot replace pinned witness",()=>{
 const f=fixture(),other=crypto.generateKeyPairSync("ed25519"),pem=other.publicKey.export({type:"spki",format:"pem"});
 const sig=crypto.sign(null,payload(f.record),other.privateKey).toString("base64");
 assert.throws(()=>audit(f.expected,f.record,pem,f.pin,sig),/DENY: execution witness anchor mismatch/);
});
test("non Ed25519 witness rejected",()=>{
 const f=fixture(),other=crypto.generateKeyPairSync("ec",{namedCurve:"prime256v1"});
 assert.throws(()=>audit(f.expected,f.record,other.publicKey.export({type:"spki",format:"pem"}),hash(other.publicKey.export({type:"spki",format:"der"})),f.sign()),/DENY: invalid execution witness key type/);
});
test("tampered signature rejected",()=>{
 const f=fixture(),sig=Buffer.from(f.sign(),"base64");sig[0]^=1;
 assert.throws(()=>audit(f.expected,f.record,f.pem,f.pin,sig.toString("base64")),/DENY: execution witness signature mismatch/);
});
test("noncanonical base64 padding bits rejected",()=>{
 const f=fixture(),sig=f.sign(),alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",i=alphabet.indexOf(sig[85]),alternate=sig.slice(0,85)+alphabet[i+1]+"==";
 assert.deepEqual(Buffer.from(alternate,"base64"),Buffer.from(sig,"base64"));
 assert.throws(()=>audit(f.expected,f.record,f.pem,f.pin,alternate),/DENY: execution witness signature mismatch/);
});
test("signature from another domain rejected",()=>{
 const f=fixture(),sig=crypto.sign(null,Buffer.from(JSON.stringify(["OTHER","EXECUTION_CLAIM",...fields.map(k=>f.record[k])])),f.keys.privateKey).toString("base64");
 assert.throws(()=>audit(f.expected,f.record,f.pem,f.pin,sig),/DENY: execution witness signature mismatch/);
});
test("invalid digest encoding rejected",()=>{
 const f=fixture();f.record.challenge="A".repeat(64);assert.throws(()=>payload(f.record),/DENY: invalid execution attestation digest/);
});
test("unknown record field rejected",()=>{
 const f=fixture();assert.throws(()=>payload({...f.record,extra:"x"}),/DENY: invalid execution attestation record/);
});
test("record accessor rejected without invocation",()=>{
 const f=fixture(),sig=f.sign();let reads=0;
 Object.defineProperty(f.record,"challenge",{enumerable:true,get(){reads++;return f.expected.challenge;}});
 assert.throws(()=>audit(f.expected,f.record,f.pem,f.pin,sig),/DENY: invalid execution attestation record/);assert.equal(reads,0);
});
test("expected and signed record use descriptors without ordinary reads",()=>{
 const f=fixture(),baseline=f.check(),sig=f.sign();let reads=0;
 const wrap=x=>new Proxy(x,{get(t,k,r){reads++;return Reflect.get(t,k,r);}});
 assert.deepEqual(audit(wrap(f.expected),wrap(f.record),f.pem,f.pin,sig),baseline);assert.equal(reads,0);
});
test("read-only verifier does not misrepresent repeated challenge as replay protection",()=>{
 const f=fixture(),a=f.check(),b=f.check();assert.deepEqual(a,b);assert.equal(b.replayProtectionVerified,false);assert.equal(b.challengeFreshnessVerified,false);
});
