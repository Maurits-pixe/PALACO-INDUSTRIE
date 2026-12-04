"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { generateKeyPairSync, sign } = require("node:crypto");
const { snapshotDigest } = require("../security/v181-dual-root-continuity");
const { TransactionalReplayLedger } = require("../security/v183-transactional-replay-ledger");
const { historyPayload, verifySignedHistory } = require("../security/v185-signed-history-verifier");

const A = "a".repeat(64), B = "b".repeat(64), C = "c".repeat(64), D = "d".repeat(64), ZERO = "0".repeat(64);
const DOMAIN = "PALACO-INDUSTRIE/v185/signed-history/1";
function snap(sequence,stateRoot,evidenceRoot,previousDigest) {
  const values={sequence,stateRoot,evidenceRoot,previousDigest};
  return {...values,digest:snapshotDigest(values)};
}
function fixture(t) {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v185-"));
  const file=path.join(dir,"state.db");
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const db=new TransactionalReplayLedger(file);
  t.after(()=>{try{db.close();}catch{}});
  const first=snap(5,A,B,ZERO),second=snap(6,C,D,first.digest),third=snap(7,B,C,second.digest);
  db.bootstrap(first,first.digest);
  const keys=generateKeyPairSync("ed25519");
  const other=generateKeyPairSync("ed25519");
  function envelope(snapshots=[first]) {
    const signature=sign(null,historyPayload(snapshots),keys.privateKey).toString("base64");
    return {domain:DOMAIN,snapshots,signature};
  }
  return {file,db,first,second,third,keys,other,envelope};
}
test("v185 verifies signed genesis roots against DB",t=>{
  const f=fixture(t),result=verifySignedHistory(f.file,f.envelope(),f.keys.publicKey);
  assert.equal(result.verdict,"SIGNED_HISTORY_MATCH_ONLY");
  assert.equal(result.historicalRootsChecked,1);
});
test("v185 verifies signed two checkpoint history",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  assert.equal(verifySignedHistory(f.file,f.envelope([f.first,f.second]),f.keys.publicKey).receiptsChecked,1);
});
test("v185 verifies complete three checkpoint history",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  f.db.commit(f.second,f.third,f.second.digest);
  assert.equal(verifySignedHistory(f.file,f.envelope([f.first,f.second,f.third]),f.keys.publicKey).historicalRootsChecked,3);
});
test("v185 rejects wrong trusted signer",t=>{
  const f=fixture(t);
  assert.throws(()=>verifySignedHistory(f.file,f.envelope(),f.other.publicKey),/signature mismatch/);
});
test("v185 rejects signature tampering",t=>{
  const f=fixture(t),e=f.envelope();
  const bytes=Buffer.from(e.signature,"base64");bytes[0]^=1;e.signature=bytes.toString("base64");
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/signature mismatch/);
});
test("v185 rejects modified signed historical root",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  const e=f.envelope([f.first,f.second]);
  e.snapshots[0]={...f.first,stateRoot:D};
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/digest mismatch/);
});
test("v185 rejects correctly rehashed but unsigned alternate roots",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  const e=f.envelope([f.first,f.second]);
  const alt=snap(5,D,B,ZERO),successor=snap(6,C,D,alt.digest);
  e.snapshots=[alt,successor];
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/signature mismatch/);
});
test("v185 rejects a signed history with missing intermediate checkpoint",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  f.db.commit(f.second,f.third,f.second.digest);
  assert.throws(()=>verifySignedHistory(f.file,f.envelope([f.first,f.second]),f.keys.publicKey),/signed head differs/);
});
test("v185 rejects a validly signed history different from database",t=>{
  const f=fixture(t),alternate=snap(6,C,A,f.first.digest);
  const signed=f.envelope([f.first,alternate]);
  assert.throws(()=>verifySignedHistory(f.file,signed,f.keys.publicKey),/signed head differs/);
});
test("v185 rejects signed dual roots when receipt history is corrupted",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);
  f.db.db.prepare("UPDATE v183_receipt SET previous_digest=?").run(A);
  assert.throws(()=>verifySignedHistory(f.file,f.envelope([f.first,f.second]),f.keys.publicKey),/historical receipt/);
});
test("v185 rejects forged extra receipt",t=>{
  const f=fixture(t);
  f.db.db.prepare("INSERT INTO v183_receipt(previous_digest,current_digest,sequence,domain) VALUES (?,?,?,?)")
    .run(A,B,9,"PALACO-INDUSTRIE/v183/atomic-receipt/1");
  assert.throws(()=>verifySignedHistory(f.file,f.envelope(),f.keys.publicKey),/missing or surplus/);
});
test("v185 rejects malformed signature encoding",t=>{
  const f=fixture(t),e=f.envelope();e.signature="not-valid!";
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/signature encoding/);
});
test("v185 rejects unknown evidence fields",t=>{
  const f=fixture(t),e=f.envelope();e.authorized=true;
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/shape/);
});
test("v185 rejects accessor evidence without evaluating it",t=>{
  const f=fixture(t),e=f.envelope();let calls=0;
  Object.defineProperty(e,"signature",{enumerable:true,get(){calls++;return "x";}});
  assert.throws(()=>verifySignedHistory(f.file,e,f.keys.publicKey),/accessor/);
  assert.equal(calls,0);
});
test("v185 rejects non-Ed25519 trusted public key",t=>{
  const f=fixture(t),key=generateKeyPairSync("rsa",{modulusLength:2048});
  assert.throws(()=>verifySignedHistory(f.file,f.envelope(),key.publicKey),/Ed25519/);
});
test("v185 refuses missing database rather than creating one",t=>{
  const f=fixture(t),missing=path.join(path.dirname(f.file),"missing.db");
  assert.throws(()=>verifySignedHistory(missing,f.envelope(),f.keys.publicKey),/ENOENT/);
  assert.equal(fs.existsSync(missing),false);
});
test("v185 read-only verification adds no receipts",t=>{
  const f=fixture(t);
  const before=f.db.db.prepare("SELECT COUNT(*) AS n FROM v183_receipt").get().n;
  verifySignedHistory(f.file,f.envelope(),f.keys.publicKey);
  assert.equal(f.db.db.prepare("SELECT COUNT(*) AS n FROM v183_receipt").get().n,before);
});
test("v185 verifies proof after reopening durable database",t=>{
  const f=fixture(t);f.db.commit(f.first,f.second,f.first.digest);f.db.close();
  assert.equal(verifySignedHistory(f.file,f.envelope([f.first,f.second]),f.keys.publicKey).receiptsChecked,1);
});
