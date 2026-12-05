"use strict";

const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {genesis,DurableIncidentRegistry}=require("../security/v191-durable-incident-registry");
const {DOMAIN,payload,checkpointHash,rootCheckpointDigest,verifyCheckpointChain,
  verifyCheckpointAgainstRegistry,detectCheckpointSplitView}=
  require("../security/v192-independent-checkpoint-witness");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64),RID="palaco-incident-test";
function keys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const first=keys(),second=keys(),rogue=keys(),pins=[
    {id:"first",publicKeyPem:first.pem},{id:"second",publicKeyPem:second.pem}];
  function signed(sequence,registryDigest,previousCheckpointDigest,signer1=first,signer2=second){
    const record={domain:DOMAIN,registryId:RID,sequence,registryDigest,previousCheckpointDigest};
    const bytes=payload(record);
    return {record,signatures:[
      {witnessId:"first",signature:sign(null,bytes,signer1.privateKey).toString("base64")},
      {witnessId:"second",signature:sign(null,bytes,signer2.privateKey).toString("base64")}
    ]};
  }
  const initial=signed(0,genesis(RID),rootCheckpointDigest(RID));
  const next=(digest=A)=>signed(1,digest,checkpointHash(initial));
  return {first,second,rogue,pins,signed,initial,next};
}
function ready(t){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v192-"));
  const file=path.join(dir,"registry.db"),db=new DurableIncidentRegistry(file,RID);
  db.bootstrap(genesis(RID));
  t.after(()=>{try{db.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
  return {db,file};
}
test("v192 validates independently signed genesis checkpoint",()=>{
  const f=setup(),result=verifyCheckpointChain([f.initial],RID,f.pins,checkpointHash(f.initial));
  assert.equal(result.verdict,"INDEPENDENT_CHECKPOINT_CHAIN_ONLY");
  assert.equal(result.checkpointsChecked,1);
});
test("v192 compares signed genesis checkpoint to local durable registry",t=>{
  const f=setup(),db=ready(t);
  const r=verifyCheckpointAgainstRegistry(db.file,RID,[f.initial],f.pins,checkpointHash(f.initial));
  assert.equal(r.verdict,"CHECKPOINT_REGISTRY_MATCH_ONLY");
});
test("v192 verifies monotone signed checkpoint chain",()=>{
  const f=setup(),next=f.next(),last=f.signed(2,B,checkpointHash(next));
  assert.equal(verifyCheckpointChain([f.initial,next,last],RID,f.pins,checkpointHash(last)).sequence,2);
});
test("v192 refuses replaced final externally authenticated checkpoint tip",()=>{
  const f=setup();assert.throws(()=>verifyCheckpointChain([f.initial],RID,f.pins,Z),/terminal trust anchor/);
});
test("v192 refuses truncated checkpoint chain against later trusted tip",()=>{
  const f=setup(),next=f.next();
  assert.throws(()=>verifyCheckpointChain([f.initial],RID,f.pins,checkpointHash(next)),/terminal trust anchor/);
});
test("v192 refuses checkpoint sequence rollback",()=>{
  const f=setup(),repeat=f.signed(0,genesis(RID),checkpointHash(f.initial));
  assert.throws(()=>verifyCheckpointChain([f.initial,repeat],RID,f.pins,checkpointHash(repeat)),/rollback/);
});
test("v192 refuses changed previous checkpoint pointer",()=>{
  const f=setup(),second=f.signed(1,A,Z);
  assert.throws(()=>verifyCheckpointChain([f.initial,second],RID,f.pins,checkpointHash(second)),/rollback/);
});
test("v192 refuses forged witness signature",()=>{
  const f=setup(),cp=f.signed(0,genesis(RID),rootCheckpointDigest(RID),f.first,f.rogue);
  assert.throws(()=>verifyCheckpointChain([cp],RID,f.pins,checkpointHash(cp)),/signature mismatch/);
});
test("v192 refuses duplicate witness public keys",()=>{
  const f=setup(),pins=[f.pins[0],{id:"second",publicKeyPem:f.first.pem}];
  assert.throws(()=>verifyCheckpointChain([f.initial],RID,pins,checkpointHash(f.initial)),/nonindependent/);
});
test("v192 refuses duplicated witness signatures",()=>{
  const f=setup();f.initial.signatures[1]={...f.initial.signatures[0]};
  assert.throws(()=>verifyCheckpointChain([f.initial],RID,f.pins,A),/duplicate witness identity/);
});
test("v192 refuses identity-substituted witness",()=>{
  const f=setup();f.initial.signatures[1].witnessId="unexpected";
  assert.throws(()=>verifyCheckpointChain([f.initial],RID,f.pins,A),/untrusted or duplicate/);
});
test("v192 refuses witness record accessor without evaluating",()=>{
  const f=setup();let calls=0;
  Object.defineProperty(f.initial.record,"sequence",{enumerable:true,get(){calls++;return 0;}});
  assert.throws(()=>verifyCheckpointChain([f.initial],RID,f.pins,A),/accessor/);
  assert.equal(calls,0);
});
test("v192 refuses signed checkpoint for different registry identity",()=>{
  const f=setup();const other=f.signed(0,genesis(RID),rootCheckpointDigest(RID));
  other.record.registryId="another";
  assert.throws(()=>verifyCheckpointChain([other],RID,f.pins,A),/rollback, fork or identity/);
});
test("v192 detects independently anchored conflicting signed checkpoint heads",()=>{
  const f=setup(),a=f.next(A),b=f.next(B);
  const result=detectCheckpointSplitView([f.initial,a],[f.initial,b],RID,f.pins,
    checkpointHash(a),checkpointHash(b));
  assert.equal(result.verdict,"CHECKPOINT_SPLIT_VIEW_DETECTED");
  assert.equal(result.splitSequence,1);
});
test("v192 recognizes same independently signed checkpoint publication",()=>{
  const f=setup(),a=f.next(A);
  const result=detectCheckpointSplitView([f.initial,a],[f.initial,a],RID,f.pins,
    checkpointHash(a),checkpointHash(a));
  assert.equal(result.verdict,"NO_COMMON_CHECKPOINT_CONFLICT_ONLY");
});
test("v192 verifies both split-view branches before accepting evidence",()=>{
  const f=setup(),a=f.next(A),b=f.next(B);
  b.signatures[1].signature=sign(null,payload(b.record),f.rogue.privateKey).toString("base64");
  assert.throws(()=>detectCheckpointSplitView([f.initial,a],[f.initial,b],RID,f.pins,
    checkpointHash(a),checkpointHash(b)),/signature mismatch/);
});
test("v192 refuses checkpoint that contradicts local register head",t=>{
  const f=setup(),db=ready(t),a=f.next(A);
  assert.throws(()=>verifyCheckpointAgainstRegistry(db.file,RID,[f.initial,a],f.pins,
    checkpointHash(a)),/signed checkpoint conflicts/);
});
test("v192 refuses modified local register digest even with pinned signed genesis",t=>{
  const f=setup(),db=ready(t);
  db.db.db.prepare("UPDATE v191_head SET digest=? WHERE id=1").run(A);
  assert.throws(()=>verifyCheckpointAgainstRegistry(db.file,RID,[f.initial],f.pins,
    checkpointHash(f.initial)),/persisted register head mismatch/);
});
test("v192 rejects missing physical database rather than creating it",t=>{
  const f=setup(),db=ready(t),missing=path.join(path.dirname(db.file),"missing.db");
  assert.throws(()=>verifyCheckpointAgainstRegistry(missing,RID,[f.initial],f.pins,
    checkpointHash(f.initial)),/ENOENT/);
  assert.equal(fs.existsSync(missing),false);
});
test("v192 refuses incomplete external witness roster",()=>{
  const f=setup();assert.throws(()=>verifyCheckpointChain([f.initial],RID,[f.pins[0]],
    checkpointHash(f.initial)),/two independent pinned/);
});
