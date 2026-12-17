"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign,createHash}=require("node:crypto");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {snapshotDigest}=require("../security/v181-dual-root-continuity");
const {TransactionalReplayLedger}=require("../security/v183-transactional-replay-ledger");
const {historyPayload}=require("../security/v185-signed-history-verifier");
const {fingerprint,stateDigest}=require("../security/v186-signer-succession-guard");
const {DOMAIN,eventPayload,genesisDigest,verifyEpochPolicy,verifyHistoricalAttestation}=
  require("../security/v187-revocation-epoch-policy");
const Z="0".repeat(64),A="a".repeat(64),B="b".repeat(64);
function makeKey(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const founder=makeKey(),witness=makeKey(),foreign=makeKey();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:"PALACO-INDUSTRIE/v186/trusted-signer-succession/1",
    initialId:"founder",initialPublicKeyPem:founder.pem,transitions:[]};
  const successionTip=stateDigest(root.initialId,root.initialFingerprint,[]);
  const policy={domain:DOMAIN,witnessPublicKeyPem:witness.pem,events:[]};
  const base=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem));
  let tip=base;
  function add(kind,signerId,historyDigest=Z,signer=witness){
    const epoch=policy.events.length+1,previousDigest=tip;
    const payload=eventPayload(epoch,kind,signerId,historyDigest,previousDigest);
    const signature=sign(null,payload,signer.privateKey).toString("base64");
    const e={epoch,kind,signerId,historyDigest,previousDigest,signature};
    policy.events.push(e);
    tip=createHash("sha256").update(JSON.stringify([DOMAIN,"EVENT",tip,payload.toString("base64"),signature])).digest("hex");
    return e;
  }
  function check(expected=tip){
    return verifyEpochPolicy(policy,register,root,successionTip,witness.pem,expected);
  }
  return {founder,witness,foreign,root,register,successionTip,policy,base,add,check,get tip(){return tip;}};
}
test("v187 empty independently anchored policy",()=>{const f=setup();assert.equal(f.check().eventsChecked,0);});
test("v187 signed historical attestation accepted",()=>{const f=setup();f.add("attest","founder",A);assert.equal(f.check().attestations.get("founder:"+A).epoch,1);});
test("v187 signed revocation closes signer",()=>{const f=setup();f.add("revoke","founder");assert.deepEqual(f.check().revokedIds,["founder"]);});
test("v187 rejects attestation after revocation",()=>{const f=setup();f.add("revoke","founder");f.add("attest","founder",A);assert.throws(()=>f.check(),/after revocation/);});
test("v187 does not retroactively invalidate prior attestation",()=>{const f=setup();f.add("attest","founder",A);f.add("revoke","founder");assert.equal(f.check().attestations.get("founder:"+A).epoch,1);});
test("v187 rejects duplicate revocation",()=>{const f=setup();f.add("revoke","founder");f.add("revoke","founder");assert.throws(()=>f.check(),/duplicate revocation/);});
test("v187 rejects duplicate attestation",()=>{const f=setup();f.add("attest","founder",A);f.add("attest","founder",A);assert.throws(()=>f.check(),/duplicate historical/);});
test("v187 rejects truncated witness history using independent end anchor",()=>{const f=setup();f.add("attest","founder",A);const tip=f.tip;f.policy.events=[];assert.throws(()=>f.check(tip),/rollback or end anchor/);});
test("v187 rejects modified witness signature",()=>{const f=setup(),e=f.add("attest","founder",A);e.signature=sign(null,eventPayload(e.epoch,e.kind,e.signerId,e.historyDigest,e.previousDigest),f.foreign.privateKey).toString("base64");assert.throws(()=>f.check(),/witness signature mismatch/);});
test("v187 rejects changed epoch",()=>{const f=setup(),e=f.add("attest","founder",A);e.epoch=2;assert.throws(()=>f.check(),/epoch gap/);});
test("v187 rejects wrong predecessor digest",()=>{const f=setup(),e=f.add("attest","founder",A);e.previousDigest=A;assert.throws(()=>f.check(),/epoch gap/);});
test("v187 rejects unknown signer",()=>{const f=setup();f.add("attest","stranger",A);assert.throws(()=>f.check(),/unknown signer/);});
test("v187 rejects substituted witness key",()=>{const f=setup();f.policy.witnessPublicKeyPem=f.foreign.pem;assert.throws(()=>f.check(),/witness substitution/);});
test("v187 rejects extra unrecognized event field",()=>{const f=setup(),e=f.add("attest","founder",A);e.approved=true;assert.throws(()=>f.check(),/invalid evidence shape/);});
test("v187 rejects accessor without reading it",()=>{const f=setup(),e=f.add("attest","founder",A);let count=0;Object.defineProperty(e,"kind",{enumerable:true,get(){count++;return "attest";}});assert.throws(()=>f.check(),/accessor/);assert.equal(count,0);});
test("v187 accepts witnessed historical signature after later revocation",t=>{
  const f=setup(),dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v187-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const filename=path.join(dir,"db.sqlite"),db=new TransactionalReplayLedger(filename);
  t.after(()=>{try{db.close();}catch{}});
  const fields={sequence:3,stateRoot:A,evidenceRoot:B,previousDigest:Z};
  const snapshot={...fields,digest:snapshotDigest(fields)};
  db.bootstrap(snapshot,snapshot.digest);
  const envelope={domain:"PALACO-INDUSTRIE/v185/signed-history/1",snapshots:[snapshot],
    signature:sign(null,historyPayload([snapshot]),f.founder.privateKey).toString("base64")};
  f.add("attest","founder",snapshot.digest);
  f.add("revoke","founder");
  const result=verifyHistoricalAttestation(filename,envelope,"founder",f.policy,f.register,
    f.root,f.successionTip,f.witness.pem,f.tip);
  assert.equal(result.verdict,"WITNESSED_HISTORICAL_MATCH_ONLY");
  assert.equal(result.attestationEpoch,1);
});
test("v187 rejects unwitnessed historical signature despite valid Ed25519",t=>{
  const f=setup(),dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v187-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const filename=path.join(dir,"db.sqlite"),db=new TransactionalReplayLedger(filename);
  t.after(()=>{try{db.close();}catch{}});
  const fields={sequence:3,stateRoot:A,evidenceRoot:B,previousDigest:Z};
  const snapshot={...fields,digest:snapshotDigest(fields)};
  db.bootstrap(snapshot,snapshot.digest);
  const envelope={domain:"PALACO-INDUSTRIE/v185/signed-history/1",snapshots:[snapshot],
    signature:sign(null,historyPayload([snapshot]),f.founder.privateKey).toString("base64")};
  assert.throws(()=>verifyHistoricalAttestation(filename,envelope,"founder",f.policy,f.register,
    f.root,f.successionTip,f.witness.pem,f.tip),/not witnessed/);
});
