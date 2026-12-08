"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {ConcurrencyAssurance,genesis}=require("../security/v192-concurrency-assurance");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function setup(t){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v192-"));
  const file=path.join(dir,"db.sqlite");
  const db=new ConcurrencyAssurance(file,"test-registry");
  t.after(()=>{try{db.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
  db.bootstrap(genesis("test-registry"));
  return {db,file};
}
test("v192 bootstrap requires external genesis",t=>{
 const {db}=setup(t);
 assert.throws(()=>db.bootstrap(genesis("test-registry")),/bootstrap replay/);
 assert.equal(db.head().sequence,0);
});
test("v192 append commits one intent without granting authority",t=>{
 const {db}=setup(t),result=db.record("one",A,db.head().digest);
 assert.equal(result.authorization,"DENY");
 assert.equal(db.audit(result.digest).sequence,1);
});
test("v192 sequential stale competing head is denied",t=>{
 const {db}=setup(t),before=db.head().digest;
 db.record("one",A,before);
 assert.throws(()=>db.record("two",B,before),/stale external predecessor/);
 assert.equal(db.head().sequence,1);
});
test("v192 separate SQLite connections cannot both use same predecessor",t=>{
 const {db,file}=setup(t),other=new ConcurrencyAssurance(file,"test-registry");
 t.after(()=>other.close());
 const anchor=db.head().digest;
 db.record("one",A,anchor);
 assert.throws(()=>other.record("two",B,anchor),/stale external predecessor/);
 assert.equal(db.audit(db.head().digest).sequence,1);
});
test("v192 identical request ID cannot be replayed with fresh head",t=>{
 const {db}=setup(t);
 db.record("same",A,db.head().digest);
 assert.throws(()=>db.record("same",B,db.head().digest),/request replay/);
 assert.equal(db.head().sequence,1);
});
test("v192 rejects malformed identifiers and digest values",t=>{
 const {db}=setup(t),head=db.head().digest;
 for(const id of ["../wrong","","space here"])assert.throws(()=>db.record(id,A,head),/identifier/);
 assert.throws(()=>db.record("good","ABC",head),/digest/);
 assert.equal(db.head().digest,head);
});
test("v192 rejects wrong external audit head",t=>{
 const {db}=setup(t);
 assert.throws(()=>db.audit(Z),/external head mismatch/);
});
test("v192 audit detects modified recorded intent",t=>{
 const {db}=setup(t);
 const result=db.record("one",A,db.head().digest);
 db.db.prepare("UPDATE v192_intents SET intent_digest=? WHERE seq=1").run(B);
 assert.throws(()=>db.audit(result.digest),/history corruption/);
});
test("v192 audit detects deleted history",t=>{
 const {db}=setup(t);
 const result=db.record("one",A,db.head().digest);
 db.db.prepare("DELETE FROM v192_intents").run();
 assert.throws(()=>db.audit(result.digest),/history length mismatch/);
});
test("v192 audit detects modified head",t=>{
 const {db}=setup(t);
 const result=db.record("one",A,db.head().digest);
 db.db.prepare("UPDATE v192_head SET digest=? WHERE id=1").run(Z);
 assert.throws(()=>db.audit(result.digest),/external head mismatch/);
});
test("v192 durable reopen preserves intent chain",t=>{
 const {db,file}=setup(t);
 const result=db.record("one",A,db.head().digest);
 const reopened=new ConcurrencyAssurance(file,"test-registry");
 assert.equal(reopened.audit(result.digest).sequence,1);
 reopened.close();
});
test("v192 rejects untrusted relative database paths",()=>{
 assert.throws(()=>new ConcurrencyAssurance("relative.sqlite","r"),/absolute/);
});
test("v192 audit refuses substituted register identity",t=>{
 const {db,file}=setup(t);
 const other=new ConcurrencyAssurance(file,"other-registry");
 assert.throws(()=>other.audit(db.head().digest),/invalid register head/);
 other.close();
});
