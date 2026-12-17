"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { snapshotDigest } = require("../security/v181-dual-root-continuity");
const { TransactionalReplayLedger: Ledger } = require("../security/v183-transactional-replay-ledger");

const A="a".repeat(64),B="b".repeat(64),C="c".repeat(64),D="d".repeat(64),Z="0".repeat(64);
function snap(sequence,stateRoot,evidenceRoot,previousDigest) {
  const values={sequence,stateRoot,evidenceRoot,previousDigest};
  return {...values,digest:snapshotDigest(values)};
}
function pair() { const p=snap(3,A,B,Z); return [p,snap(4,C,D,p.digest)]; }
function temp(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v183-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  return path.join(dir,"state.db");
}
function ready(t) {
  const file=temp(t),db=new Ledger(file),[p,c]=pair();
  db.bootstrap(p,p.digest);
  t.after(()=>{try{db.close();}catch{}});
  return {db,file,p,c};
}
test("v183 bootstrap and atomic receipt plus head transition", t=>{
  const {db,p,c}=ready(t);
  assert.equal(db.commit(p,c,p.digest).verdict,"ATOMIC_LOCAL_COMMIT_ONLY");
  assert.equal(db.head().digest,c.digest);
  assert.equal(db.receipt(p.digest).currentDigest,c.digest);
});
test("v183 replay fails without partial mutation",t=>{
  const {db,p,c}=ready(t);db.commit(p,c,p.digest);
  assert.throws(()=>db.commit(p,c,p.digest),/persisted head mismatch/);
  assert.equal(db.head().digest,c.digest);
});
test("v183 conflicting successor cannot reuse predecessor",t=>{
  const {db,p,c}=ready(t);db.commit(p,c,p.digest);
  assert.throws(()=>db.commit(p,snap(4,B,C,p.digest),p.digest),/persisted head mismatch/);
});
test("v183 wrong authenticated anchor changes nothing",t=>{
  const {db,p,c}=ready(t);
  assert.throws(()=>db.commit(p,c,A));
  assert.equal(db.head().digest,p.digest);assert.equal(db.receipt(p.digest),null);
});
test("v183 tampered root leaves transaction unchanged",t=>{
  const {db,p,c}=ready(t);c.stateRoot=A;
  assert.throws(()=>db.commit(p,c,p.digest));
  assert.equal(db.head().digest,p.digest);
});
test("v183 bootstrapping twice is rejected",t=>{
  const {db,p}=ready(t);
  assert.throws(()=>db.bootstrap(p,p.digest),/already bootstrapped/);
});
test("v183 invalid bootstrap anchor is rejected",t=>{
  const db=new Ledger(temp(t)),[p]=pair();t.after(()=>db.close());
  assert.throws(()=>db.bootstrap(p,A),/untrusted bootstrap/);
  assert.equal(db.head(),null);
});
test("v183 reopens durable database with receipt",t=>{
  const {db,file,p,c}=ready(t);db.commit(p,c,p.digest);db.close();
  const reopened=new Ledger(file);
  assert.equal(reopened.head().digest,c.digest);
  assert.equal(reopened.receipt(p.digest).currentDigest,c.digest);
  reopened.close();
});
test("v183 second database handle observes consumed predecessor",t=>{
  const {db,file,p,c}=ready(t),other=new Ledger(file);
  t.after(()=>other.close());
  db.commit(p,c,p.digest);
  assert.equal(other.head().digest,c.digest);
  assert.throws(()=>other.commit(p,c,p.digest),/persisted head mismatch/);
});
test("v183 valid successive handoffs advance monotonically",t=>{
  const {db,p,c}=ready(t);db.commit(p,c,p.digest);
  const next=snap(5,B,C,c.digest);
  db.commit(c,next,c.digest);
  assert.equal(db.head().sequence,5);
});
test("v183 rejects relative database paths",()=>{
  assert.throws(()=>new Ledger("foo.db"),/absolute/);
});
test("v183 refuses invalid receipt digest",t=>{
  const {db}=ready(t);assert.throws(()=>db.receipt("../"),/invalid predecessor/);
});
test("v183 transaction rolls back when receipt already exists",t=>{
  const {db,p,c}=ready(t);
  db.db.prepare("INSERT INTO v183_receipt(previous_digest,current_digest,sequence,domain) VALUES (?,?,?,?)")
    .run(p.digest,c.digest,4,"PALACO-INDUSTRIE/v183/atomic-receipt/1");
  assert.throws(()=>db.commit(p,c,p.digest),/already consumed/);
  assert.equal(db.head().digest,p.digest);
});
test("v183 database uniqueness rejects duplicate predecessor",t=>{
  const {db,p,c}=ready(t);db.commit(p,c,p.digest);
  assert.throws(()=>db.db.prepare("INSERT INTO v183_receipt(previous_digest,current_digest,sequence,domain) VALUES (?,?,?,?)")
    .run(p.digest,A,8,"PALACO-INDUSTRIE/v183/atomic-receipt/1"),/UNIQUE/);
});
