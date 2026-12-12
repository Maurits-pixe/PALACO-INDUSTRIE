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
const {DOMAIN,inspect,audit}=require("../security/v280-parser-execution-challenge-checkpoint");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
const table="parser_execution_challenges_v280";
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-checkpoint-")),file=path.join(dir,"registry.sqlite"),registry=open(file);
 t.after(()=>{registry.close();fs.rmSync(dir,{recursive:true,force:true});});
 const keys=crypto.generateKeyPairSync("ed25519"),pem=keys.publicKey.export({type:"spki",format:"pem"}),pin=hash(keys.publicKey.export({type:"spki",format:"der"}));
 const context=Object.fromEntries(["parserDigest","configurationDigest","manifestDigest","adapterEvidenceDigest","convergenceDigest","environmentDigest"].map(k=>[k,hash(k)]));
 const issue=()=>registry.issue(context,pin,300000);
 const consume=r=>registry.consume(r,pem,crypto.sign(null,payload(r),keys.privateKey).toString("base64"));
 function edit(sql,...args){const db=new DatabaseSync(file);try{db.prepare(sql).run(...args);}finally{db.close();}}
 return {dir,file,registry,issue,consume,edit,pin};
}
test("empty checkpoint matches independently calculated genesis",t=>{
 const f=fixture(t),g=hash(JSON.stringify([DOMAIN,"GENESIS"])),v=inspect(f.file);
 assert.equal(v.checkpointDigest,hash(JSON.stringify([DOMAIN,"CHECKPOINT",g,0,0])));
 assert.equal(v.rowsChecked,0);assert.equal(v.consumedChallenges,0);
});
test("issued checkpoint matches independent canonical row envelope",t=>{
 const f=fixture(t),r=f.issue(),g=hash(JSON.stringify([DOMAIN,"GENESIS"]));
 const row=hash(JSON.stringify([DOMAIN,"ROW",g,r.expected.challenge,hash(payload(r.expected)),f.pin,r.issuedMs,r.expiresMs,null]));
 assert.equal(inspect(f.file).checkpointDigest,hash(JSON.stringify([DOMAIN,"CHECKPOINT",row,1,0])));
});
test("anchored state preserves explicit trust limits",t=>{
 const f=fixture(t);f.issue();const p=inspect(f.file),v=audit(f.file,p.checkpointDigest);
 assert.equal(v.exactCheckpointMatch,true);assert.equal(v.rowsChecked,1);assert.ok(Object.isFrozen(v));
 for(const k of ["externalAnchorIndependentlyAuthenticated","databaseRollbackProtectionVerified","parserExecutionIndependentlyVerified","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");
});
test("consumption changes checkpoint and invalidates previous pin",t=>{
 const f=fixture(t),r=f.issue(),before=inspect(f.file);f.consume(r.expected);const after=inspect(f.file);
 assert.equal(after.consumedChallenges,1);assert.notEqual(after.checkpointDigest,before.checkpointDigest);
 assert.throws(()=>audit(f.file,before.checkpointDigest),/DENY: challenge checkpoint anchor mismatch/);
});
test("historical closed database copy is rejected against current external pin",t=>{
 const f=fixture(t),r=f.issue(),old=path.join(f.dir,"old.sqlite");
 f.registry.close();fs.copyFileSync(f.file,old);
 // A legitimate later issuance changes the durable state.
 const h=open(f.file);try{const {challenge,...context}=r.expected;h.issue(context,f.pin,300000);}finally{h.close();}
 const current=inspect(f.file),historical=inspect(old);
 assert.equal(historical.rowsChecked,1);assert.equal(current.rowsChecked,2);
 assert.throws(()=>audit(old,current.checkpointDigest),/DENY: challenge checkpoint anchor mismatch/);
});
test("deleted challenge rejected against retained checkpoint",t=>{
 const f=fixture(t),r=f.issue(),before=inspect(f.file);
 f.edit("DELETE FROM "+table+" WHERE challenge=?",r.expected.challenge);
 assert.throws(()=>audit(f.file,before.checkpointDigest),/DENY: challenge checkpoint anchor mismatch/);
});
test("changed valid witness pin changes checkpoint",t=>{
 const f=fixture(t),r=f.issue(),before=inspect(f.file);
 f.edit("UPDATE "+table+" SET witness_pin=? WHERE challenge=?",hash("other"),r.expected.challenge);
 assert.throws(()=>audit(f.file,before.checkpointDigest),/DENY: challenge checkpoint anchor mismatch/);
});
test("invalid consumption digest rejected even without external pin",t=>{
 const f=fixture(t),r=f.issue();f.consume(r.expected);
 f.edit("UPDATE "+table+" SET attestation_digest=? WHERE challenge=?",hash("other"),r.expected.challenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid checkpoint consumption/);
});
test("consumption outside issuance window rejected",t=>{
 const f=fixture(t),r=f.issue();f.consume(r.expected);
 f.edit("UPDATE "+table+" SET consumed_ms=expires_ms WHERE challenge=?",r.expected.challenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid checkpoint consumption/);
});
test("challenge identity mismatch in stored context rejected",t=>{
 const f=fixture(t),r=f.issue();
 f.edit("UPDATE "+table+" SET expected=? WHERE challenge=?",JSON.stringify({...r.expected,challenge:hash("other")}),r.expected.challenge);
 assert.throws(()=>inspect(f.file),/DENY: checkpoint challenge binding mismatch/);
});
test("excessive validity window rejected",t=>{
 const f=fixture(t),r=f.issue();
 f.edit("UPDATE "+table+" SET expires_ms=issued_ms+300001 WHERE challenge=?",r.expected.challenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid checkpoint row/);
});
test("canonical context field ordering does not alter checkpoint",t=>{
 const f=fixture(t),r=f.issue(),before=inspect(f.file);
 f.edit("UPDATE "+table+" SET expected=? WHERE challenge=?",JSON.stringify(Object.fromEntries(Object.entries(r.expected).reverse())),r.expected.challenge);
 assert.deepEqual(inspect(f.file),before);
});
test("invalid external pin is rejected",t=>{
 const f=fixture(t);assert.throws(()=>audit(f.file,"INVALID"),/DENY: invalid checkpoint digest/);
});
test("inspection does not create missing database",t=>{
 const f=fixture(t),missing=path.join(f.dir,"missing.sqlite");
 assert.throws(()=>inspect(missing));assert.equal(fs.existsSync(missing),false);
});
