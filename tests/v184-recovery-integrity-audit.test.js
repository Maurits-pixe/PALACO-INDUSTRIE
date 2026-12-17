"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { snapshotDigest } = require("../security/v181-dual-root-continuity");
const { TransactionalReplayLedger } = require("../security/v183-transactional-replay-ledger");
const { auditRecovery } = require("../security/v184-recovery-integrity-audit");

const A="a".repeat(64),B="b".repeat(64),C="c".repeat(64),D="d".repeat(64),Z="0".repeat(64);
const DOMAIN="PALACO-INDUSTRIE/v183/atomic-receipt/1";
function snap(sequence,stateRoot,evidenceRoot,previousDigest) {
  const values={sequence,stateRoot,evidenceRoot,previousDigest};
  return {...values,digest:snapshotDigest(values)};
}
function fixture(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v184-"));
  const file=path.join(dir,"state.db");
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const db=new TransactionalReplayLedger(file);
  t.after(()=>{try{db.close();}catch{}});
  const initial=snap(5,A,B,Z);
  const next=snap(6,C,D,initial.digest);
  db.bootstrap(initial,initial.digest);
  const anchors=(expectedHeadDigest=initial.digest)=>({
    initialDigest:initial.digest,initialSequence:5,expectedHeadDigest
  });
  return {file,db,initial,next,anchors};
}
function receiptInsert(db,prev,current,seq,domain=DOMAIN) {
  db.db.prepare("INSERT INTO v183_receipt(previous_digest,current_digest,sequence,domain) VALUES (?,?,?,?)")
    .run(prev,current,seq,domain);
}
test("v184 validates bootstrapped zero-receipt checkpoint",t=>{
  const f=fixture(t);
  const result=auditRecovery(f.file,f.anchors());
  assert.equal(result.verdict,"LOGICAL_RECOVERY_AUDIT_ONLY");
  assert.equal(result.receiptsChecked,0);
});
test("v184 validates a committed receipt and authenticated head",t=>{
  const f=fixture(t);
  f.db.commit(f.initial,f.next,f.initial.digest);
  const result=auditRecovery(f.file,f.anchors(f.next.digest));
  assert.equal(result.receiptsChecked,1);
  assert.equal(result.sequence,6);
  assert.equal(Object.isFrozen(result),true);
});
test("v184 validates multiple sequential committed receipts",t=>{
  const f=fixture(t);
  f.db.commit(f.initial,f.next,f.initial.digest);
  const third=snap(7,B,C,f.next.digest);
  f.db.commit(f.next,third,f.next.digest);
  assert.equal(auditRecovery(f.file,f.anchors(third.digest)).receiptsChecked,2);
});
test("v184 rejects a stale externally authenticated head",t=>{
  const f=fixture(t);
  f.db.commit(f.initial,f.next,f.initial.digest);
  assert.throws(()=>auditRecovery(f.file,f.anchors()),/authenticated head/);
});
test("v184 rejects incorrect genesis anchor",t=>{
  const f=fixture(t);
  assert.throws(()=>auditRecovery(f.file,{
    initialDigest:A,initialSequence:5,expectedHeadDigest:f.initial.digest
  }),/head\/receipt history mismatch/);
});
test("v184 rejects a receipt sequence gap",t=>{
  const f=fixture(t);
  receiptInsert(f.db,f.initial.digest,f.next.digest,9);
  assert.throws(()=>auditRecovery(f.file,f.anchors()),/sequence gap/);
});
test("v184 rejects forked receipt predecessor",t=>{
  const f=fixture(t);
  receiptInsert(f.db,B,f.next.digest,6);
  assert.throws(()=>auditRecovery(f.file,f.anchors()),/history fork/);
});
test("v184 rejects receipt history without checkpoint advancement",t=>{
  const f=fixture(t);
  receiptInsert(f.db,f.initial.digest,f.next.digest,6);
  assert.throws(()=>auditRecovery(f.file,f.anchors()),/head\/receipt history mismatch/);
});
test("v184 rejects a manually advanced checkpoint without receipt",t=>{
  const f=fixture(t);
  f.db.db.prepare("UPDATE v183_checkpoint SET sequence=?,state_root=?,evidence_root=?,previous_digest=?,digest=? WHERE id=1")
    .run(f.next.sequence,f.next.stateRoot,f.next.evidenceRoot,f.next.previousDigest,f.next.digest);
  assert.throws(()=>auditRecovery(f.file,f.anchors(f.next.digest)),/head\/receipt history mismatch/);
});
test("v184 rejects tampered checkpoint digest and roots",t=>{
  const f=fixture(t);
  f.db.db.prepare("UPDATE v183_checkpoint SET state_root=? WHERE id=1").run(C);
  assert.throws(()=>auditRecovery(f.file,f.anchors()),/digest mismatch/);
});
test("v184 rejects receipt domain tampering",t=>{
  const f=fixture(t);
  f.db.commit(f.initial,f.next,f.initial.digest);
  assert.throws(()=>f.db.db.prepare("UPDATE v183_receipt SET domain='wrong'").run(),/CHECK/);
  assert.equal(auditRecovery(f.file,f.anchors(f.next.digest)).receiptsChecked,1);
});
test("v184 rejects multiple checkpoint records",t=>{
  const f=fixture(t);
  assert.throws(()=>f.db.db.prepare("INSERT INTO v183_checkpoint(id,sequence,state_root,evidence_root,previous_digest,digest) VALUES (2,1,?,?,?,?)")
    .run(A,B,Z,C),/CHECK/);
  assert.equal(auditRecovery(f.file,f.anchors()).receiptsChecked,0);
});
test("v184 refuses nonexistent database rather than creating one",t=>{
  const f=fixture(t);
  assert.throws(()=>auditRecovery(path.join(path.dirname(f.file),"not-there.db"),f.anchors()),/ENOENT/);
  assert.equal(fs.existsSync(path.join(path.dirname(f.file),"not-there.db")),false);
});
test("v184 refuses malformed anchor shape",t=>{
  const f=fixture(t);
  assert.throws(()=>auditRecovery(f.file,{initialDigest:f.initial.digest}),/anchors required/);
});
test("v184 refuses invalid initial sequence",t=>{
  const f=fixture(t);
  assert.throws(()=>auditRecovery(f.file,{...f.anchors(),initialSequence:-1}),/initial sequence/);
});
test("v184 read-only audit does not append receipts",t=>{
  const f=fixture(t);
  const before=f.db.db.prepare("SELECT COUNT(*) AS n FROM v183_receipt").get().n;
  auditRecovery(f.file,f.anchors());
  const after=f.db.db.prepare("SELECT COUNT(*) AS n FROM v183_receipt").get().n;
  assert.equal(after,before);
});
