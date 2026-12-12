"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const {open}=require("../security/v280-parser-recovery-ledger-reopening-challenge-registry");
const {payload}=require("../security/v280-parser-recovery-ledger-reopening-attestation");
const {DOMAIN,inspect,audit}=require("../security/v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
const table="parser_reopening_challenges_v280";
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-recovery-checkpoint-")),file=path.join(dir,"registry.sqlite"),h=open(file);
 t.after(()=>{h.close();fs.rmSync(dir,{recursive:true,force:true});});
 const keys=[crypto.generateKeyPairSync("ed25519"),crypto.generateKeyPairSync("ed25519")];
 const pin=k=>hash(k.publicKey.export({type:"spki",format:"der"})),pins=keys.map(pin);
 const context={registryDigest:hash("registry"),checkpointDigest:hash("checkpoint"),historyHeadDigest:hash("history")};
 const issue=()=>h.issue(context,...pins,300000);
 const sign=r=>keys.map(k=>({publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}),fingerprint:pin(k),signature:crypto.sign(null,payload(r),k.privateKey).toString("base64")}));
 function sql(query,...args){const db=new DatabaseSync(file);try{return db.prepare(query).run(...args);}finally{db.close();}}
 return {dir,file,h,pins,issue,sign,sql};
}
test("empty reopening checkpoint has canonical genesis digest",t=>{
 const f=fixture(t),g=hash(JSON.stringify([DOMAIN,"GENESIS"]));
 assert.deepEqual(inspect(f.file),{checkpointDigest:hash(JSON.stringify([DOMAIN,"CHECKPOINT",g,0,0])),rowsChecked:0,consumedChallenges:0});
});
test("independent single-row checkpoint calculation binds both witness pins and time",t=>{
 const f=fixture(t),v=f.issue(),r=v.expected,g=hash(JSON.stringify([DOMAIN,"GENESIS"]));
 const row=hash(JSON.stringify([DOMAIN,"ROW",g,r.reopeningChallenge,hash(payload(r)),...f.pins,v.issuedMs,v.expiresMs,null]));
 assert.deepEqual(inspect(f.file),{checkpointDigest:hash(JSON.stringify([DOMAIN,"CHECKPOINT",row,1,0])),rowsChecked:1,consumedChallenges:0});
});
test("successful checkpoint comparison preserves constitutional denial and trust limits",t=>{
 const f=fixture(t);f.issue();const state=inspect(f.file),v=audit(f.file,state.checkpointDigest);
 assert.equal(v.exactCheckpointMatch,true);assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
 for(const k of ["storedWitnessSignaturesReverified","externalAnchorIndependentlyAuthenticated","databaseRollbackProtectionVerified","reopeningExecutionAllowed","executionAllowed","releaseAllowed"])assert.equal(v[k],false);
});
test("consumption changes digest without changing row count",t=>{
 const f=fixture(t),r=f.issue().expected,before=inspect(f.file);f.h.consume(r,f.sign(r));const after=inspect(f.file);
 assert.notEqual(after.checkpointDigest,before.checkpointDigest);assert.equal(after.rowsChecked,before.rowsChecked);assert.equal(after.consumedChallenges,1);
 assert.throws(()=>audit(f.file,before.checkpointDigest),/DENY: reopening checkpoint anchor mismatch/);
});
test("historical closed database copy rejected against newer retained checkpoint",t=>{
 const f=fixture(t);f.issue();const before=inspect(f.file);f.h.close();
 const historical=path.join(f.dir,"historical.sqlite");fs.copyFileSync(f.file,historical);
 const h=open(f.file);try{const r=h.issue({registryDigest:hash("registry2"),checkpointDigest:hash("checkpoint2"),historyHeadDigest:hash("history2")},...f.pins).expected;h.consume(r,f.sign(r));}finally{h.close();}
 const current=inspect(f.file);assert.equal(inspect(historical).checkpointDigest,before.checkpointDigest);
 assert.throws(()=>audit(historical,current.checkpointDigest),/DENY: reopening checkpoint anchor mismatch/);
});
test("deleted reopening row detected against retained checkpoint",t=>{
 const f=fixture(t),r=f.issue().expected,pin=inspect(f.file).checkpointDigest;
 f.sql("DELETE FROM "+table+" WHERE challenge=?",r.reopeningChallenge);
 assert.throws(()=>audit(f.file,pin),/DENY: reopening checkpoint anchor mismatch/);
});
for(const column of ["first_pin","second_pin"])test("changed "+column+" detected against retained checkpoint",t=>{
 const f=fixture(t),r=f.issue().expected,pin=inspect(f.file).checkpointDigest;
 f.sql("UPDATE "+table+" SET "+column+"=? WHERE challenge=?",hash("replacement "+column),r.reopeningChallenge);
 assert.throws(()=>audit(f.file,pin),/DENY: reopening checkpoint anchor mismatch/);
});
test("swapped witness pin positions change exact-state digest",t=>{
 const f=fixture(t),r=f.issue().expected,pin=inspect(f.file).checkpointDigest;
 f.sql("UPDATE "+table+" SET first_pin=second_pin,second_pin=first_pin WHERE challenge=?",r.reopeningChallenge);
 assert.throws(()=>audit(f.file,pin),/DENY: reopening checkpoint anchor mismatch/);
});
test("forged consumed claim digest rejected",t=>{
 const f=fixture(t),r=f.issue().expected;f.h.consume(r,f.sign(r));
 f.sql("UPDATE "+table+" SET claim_digest=? WHERE challenge=?",hash("forged"),r.reopeningChallenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid reopening checkpoint consumption/);
});
test("consumption at exclusive expiry boundary rejected",t=>{
 const f=fixture(t),v=f.issue(),r=v.expected;f.h.consume(r,f.sign(r));
 f.sql("UPDATE "+table+" SET consumed_ms=? WHERE challenge=?",v.expiresMs,r.reopeningChallenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid reopening checkpoint consumption/);
});
test("stored context challenge mismatch rejected",t=>{
 const f=fixture(t),r=f.issue().expected;
 f.sql("UPDATE "+table+" SET expected=? WHERE challenge=?",JSON.stringify({...r,reopeningChallenge:hash("wrong")}),r.reopeningChallenge);
 assert.throws(()=>inspect(f.file),/DENY: reopening checkpoint challenge binding mismatch/);
});
test("oversized stored lifetime rejected",t=>{
 const f=fixture(t),v=f.issue();f.sql("UPDATE "+table+" SET expires_ms=? WHERE challenge=?",v.issuedMs+300001,v.expected.reopeningChallenge);
 assert.throws(()=>inspect(f.file),/DENY: invalid reopening checkpoint row/);
});
test("canonical claim property reordering preserves checkpoint digest",t=>{
 const f=fixture(t),r=f.issue().expected,before=inspect(f.file);
 f.sql("UPDATE "+table+" SET expected=? WHERE challenge=?",JSON.stringify(Object.fromEntries(Object.entries(r).reverse())),r.reopeningChallenge);
 assert.deepEqual(inspect(f.file),before);
});
test("valid context replacement detected against retained checkpoint",t=>{
 const f=fixture(t),r=f.issue().expected,pin=inspect(f.file).checkpointDigest;
 f.sql("UPDATE "+table+" SET expected=? WHERE challenge=?",JSON.stringify({...r,historyHeadDigest:hash("other history")}),r.reopeningChallenge);
 assert.throws(()=>audit(f.file,pin),/DENY: reopening checkpoint anchor mismatch/);
});
test("malformed external pin denied before database access",t=>{
 const f=fixture(t),missing=path.join(f.dir,"missing.sqlite");
 assert.throws(()=>audit(missing,"INVALID"),/DENY: invalid reopening checkpoint digest/);assert.equal(fs.existsSync(missing),false);
});
test("read-only inspection never creates missing database",t=>{
 const f=fixture(t),missing=path.join(f.dir,"missing.sqlite");
 assert.throws(()=>inspect(missing));assert.equal(fs.existsSync(missing),false);
});

test("reopening checkpoint domain differs from execution recovery checkpoint even when empty",t=>{
 const f=fixture(t),other=path.join(f.dir,"recovery.sqlite");
 const h=require("../security/v280-parser-recovery-challenge-registry").open(other);h.close();
 const v=require("../security/v280-parser-recovery-challenge-checkpoint").inspect(other);
 assert.notEqual(inspect(f.file).checkpointDigest,v.checkpointDigest);
});
test("canonical multi-row ordering independent of physical insertion order",t=>{
 const f=fixture(t);f.issue();const r=f.issue().expected;f.h.consume(r,f.sign(r));
 const before=inspect(f.file),db=new DatabaseSync(f.file);
 try{
  db.exec("BEGIN IMMEDIATE");
  const rows=db.prepare("SELECT * FROM "+table+" ORDER BY challenge DESC").all();
  db.exec("DELETE FROM "+table);
  const insert=db.prepare("INSERT INTO "+table+"(challenge,expected,first_pin,second_pin,issued_ms,expires_ms,consumed_ms,claim_digest) VALUES(?,?,?,?,?,?,?,?)");
  for(const x of rows)insert.run(x.challenge,x.expected,x.first_pin,x.second_pin,x.issued_ms,x.expires_ms,x.consumed_ms,x.claim_digest);
  db.exec("COMMIT");
 }finally{db.close();}
 assert.deepEqual(inspect(f.file),before);
});
test("resetting a consumed reopening challenge changes retained checkpoint",t=>{
 const f=fixture(t),r=f.issue().expected;f.h.consume(r,f.sign(r));const pin=inspect(f.file).checkpointDigest;
 f.sql("UPDATE "+table+" SET consumed_ms=NULL,claim_digest=NULL WHERE challenge=?",r.reopeningChallenge);
 assert.throws(()=>audit(f.file,pin),/DENY: reopening checkpoint anchor mismatch/);
});
