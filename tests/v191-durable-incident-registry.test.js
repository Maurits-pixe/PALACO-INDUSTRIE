"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {createHash,generateKeyPairSync,sign}=require("node:crypto");
const {fingerprint,stateDigest}=require("../security/v186-signer-succession-guard");
const {eventPayload,genesisDigest}=require("../security/v187-revocation-epoch-policy");
const {timePayload,timeGenesis}=require("../security/v188-independent-time-witness");
const {DOMAIN:INCIDENT_DOMAIN,timelineDigest,incidentPayload,receiptPayload}=
  require("../security/v190-signed-equivocation-handoff");
const {genesis,DurableIncidentRegistry}=require("../security/v191-durable-incident-registry");
const EVENT_DOMAIN="PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1";
const TIME_DOMAIN="PALACO-INDUSTRIE/v188/independent-time-witness/1";
const A="a".repeat(64),Z="0".repeat(64);
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function keys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function evidence(unixA=1700000001000,unixB=1700000001200){
  const founder=keys(),witness=keys(),clock=keys(),investigator=keys(),reviewerA=keys(),reviewerB=keys();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:"PALACO-INDUSTRIE/v186/trusted-signer-succession/1",
    initialId:"founder",initialPublicKeyPem:founder.pem,transitions:[]};
  const successionTip=stateDigest(root.initialId,root.initialFingerprint,[]);
  let eventTip=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem));
  const p=eventPayload(1,"attest","founder",A,eventTip);
  const eventSignature=sign(null,p,witness.privateKey).toString("base64");
  const policy={domain:EVENT_DOMAIN,witnessPublicKeyPem:witness.pem,events:[{
    epoch:1,kind:"attest",signerId:"founder",historyDigest:A,
    previousDigest:eventTip,signature:eventSignature}]};
  eventTip=hash([EVENT_DOMAIN,"EVENT",eventTip,p.toString("base64"),eventSignature]);
  function view(unixMs){
    const previousDigest=timeGenesis(genesisDigest(root.initialFingerprint,root.initialId,
      fingerprint(witness.pem)),successionTip,fingerprint(clock.pem));
    const payload=timePayload(1,unixMs,eventTip,successionTip,previousDigest);
    const signature=sign(null,payload,clock.privateKey).toString("base64");
    const timeline={domain:TIME_DOMAIN,timeWitnessPublicKeyPem:clock.pem,
      stamps:[{epoch:1,unixMs,eventDigest:eventTip,successionDigest:successionTip,previousDigest,signature}]};
    return {timeline,trustedTimeTip:hash([TIME_DOMAIN,"STAMP",previousDigest,payload.toString("base64"),signature])};
  }
  const left=view(unixA),right=view(unixB);
  const record={domain:INCIDENT_DOMAIN,observerId:"clock",divergentEpoch:1,
    leftTimeTip:left.trustedTimeTip,rightTimeTip:right.trustedTimeTip,
    leftTimelineDigest:timelineDigest(left.timeline),rightTimelineDigest:timelineDigest(right.timeline)};
  const trust={policy,register,root,successionTip,policyWitnessPem:witness.pem,
    policyWitnessTip:eventTip,
    leftPin:{id:"clock",publicKeyPem:clock.pem,trustedTimeTip:left.trustedTimeTip},
    rightPin:{id:"clock",publicKeyPem:clock.pem,trustedTimeTip:right.trustedTimeTip},
    bounds:{notBeforeMs:1700000000000,notAfterMs:1800000000000},
    investigatorPublicKeyPem:investigator.pem,
    reviewers:[{id:"A",publicKeyPem:reviewerA.pem},{id:"B",publicKeyPem:reviewerB.pem}]};
  const payload=incidentPayload(record),incidentDigest=createHash("sha256").update(payload).digest("hex");
  const bundle={record,leftTimeline:left.timeline,rightTimeline:right.timeline,
    investigatorSignature:sign(null,payload,investigator.privateKey).toString("base64"),
    receipts:[
      {reviewerId:"A",incidentDigest,signature:sign(null,receiptPayload(incidentDigest,"A"),reviewerA.privateKey).toString("base64")},
      {reviewerId:"B",incidentDigest,signature:sign(null,receiptPayload(incidentDigest,"B"),reviewerB.privateKey).toString("base64")}
    ]};
  return {bundle,trust};
}
function ready(t){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v191-"));
  const file=path.join(dir,"incidents.sqlite");
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const db=new DurableIncidentRegistry(file,"palaco-incidents-test");
  t.after(()=>{try{db.close();}catch{}});
  db.bootstrap(genesis("palaco-incidents-test"));
  return {db,file};
}
test("v191 bootstraps separately anchored durable head",t=>{
  const {db}=ready(t);
  assert.equal(db.head().digest,genesis("palaco-incidents-test"));
  assert.equal(db.audit(db.head().digest).incidentsChecked,0);
});
test("v191 atomically persists incident and two independently signed receipts",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  const result=db.append(bundle,trust,db.head().digest);
  assert.equal(result.verdict,"DURABLE_INCIDENT_RECORDED_ONLY");
  assert.equal(db.audit(result.digest).receiptsChecked,2);
});
test("v191 rejects replay of same signed incident",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  db.append(bundle,trust,db.head().digest);
  assert.throws(()=>db.append(bundle,trust,db.head().digest),/UNIQUE/);
  assert.equal(db.head().sequence,1);
});
test("v191 rejects stale authenticated predecessor without modification",t=>{
  const {db}=ready(t),initial=db.head().digest,{bundle,trust}=evidence();
  db.append(bundle,trust,initial);
  const other=evidence(1700000001000,1700000001400);
  assert.throws(()=>db.append(other.bundle,other.trust,initial),/stale or unauthenticated/);
  assert.equal(db.head().sequence,1);
});
test("v191 two independent connections cannot consume same head",t=>{
  const {db,file}=ready(t),other=new DurableIncidentRegistry(file,"palaco-incidents-test");
  t.after(()=>other.close());
  const anchor=db.head().digest,{bundle,trust}=evidence();
  db.append(bundle,trust,anchor);
  const distinct=evidence(1700000001000,1700000001500);
  assert.throws(()=>other.append(distinct.bundle,distinct.trust,anchor),/stale or unauthenticated/);
});
test("v191 durable reopen retains evidence and receipts",t=>{
  const {db,file}=ready(t),{bundle,trust}=evidence();
  const commit=db.append(bundle,trust,db.head().digest);
  const reopened=new DurableIncidentRegistry(file,"palaco-incidents-test");
  assert.equal(reopened.audit(commit.digest).incidentsChecked,1);
  reopened.close();
});
test("v191 invalid handoff does not write partial incident or receipts",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  bundle.receipts[0].incidentDigest=Z;
  assert.throws(()=>db.append(bundle,trust,db.head().digest),/receipt incident digest/);
  assert.equal(db.audit(db.head().digest).receiptsChecked,0);
});
test("v191 requires independent caller authenticated genesis digest",t=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v191-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const db=new DurableIncidentRegistry(path.join(dir,"db"),"other");
  t.after(()=>db.close());
  assert.throws(()=>db.bootstrap(Z),/external genesis anchor mismatch/);
  assert.equal(db.head(),null);
});
test("v191 prevents bootstrap replay",t=>{
  const {db}=ready(t);
  assert.throws(()=>db.bootstrap(genesis("palaco-incidents-test")),/already initialized/);
});
test("v191 refuses wrong external head on read-only audit",t=>{
  const {db}=ready(t);
  assert.throws(()=>db.audit(Z),/authenticated external anchor/);
});
test("v191 audit detects modified incident evidence archive",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  const result=db.append(bundle,trust,db.head().digest);
  db.db.prepare("UPDATE v191_incidents SET evidence_json=? WHERE sequence=1").run("{}");
  assert.throws(()=>db.audit(result.digest),/archive corrupted/);
});
test("v191 audit detects missing durable receipt",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  const result=db.append(bundle,trust,db.head().digest);
  db.db.prepare("DELETE FROM v191_receipts WHERE reviewer_id='B'").run();
  assert.throws(()=>db.audit(result.digest),/missing or surplus/);
});
test("v191 audit detects changed durable reviewer signature",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  const result=db.append(bundle,trust,db.head().digest);
  db.db.prepare("UPDATE v191_receipts SET signature='tampered' WHERE reviewer_id='B'").run();
  assert.throws(()=>db.audit(result.digest),/stored reviewer receipt mismatch/);
});
test("v191 audit detects register chain fork",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  const result=db.append(bundle,trust,db.head().digest);
  db.db.prepare("UPDATE v191_incidents SET previous_digest=? WHERE sequence=1").run(Z);
  assert.throws(()=>db.audit(result.digest),/incident chain/);
});
test("v191 protects observer/epoch uniqueness with database constraint",t=>{
  const {db}=ready(t),a=evidence();
  const result=db.append(a.bundle,a.trust,db.head().digest);
  const second=evidence(1700000001000,1700000001600);
  assert.throws(()=>db.append(second.bundle,second.trust,result.digest),/UNIQUE/);
  assert.equal(db.head().sequence,1);
});
test("v191 audit detects unauthenticated registry identity substitution",t=>{
  const {db,file}=ready(t);
  assert.throws(()=>{const other=new DurableIncidentRegistry(file,"impostor");try{other.audit(db.head().digest);}finally{other.close();}},/identity/);
});
test("v191 rejects relative database file path",()=>{
  assert.throws(()=>new DurableIncidentRegistry("relative.sqlite","name"),/absolute/);
});
test("v191 rejects malformed receipt bytes before persistent mutation",t=>{
  const {db}=ready(t),{bundle,trust}=evidence();
  bundle.receipts[1].signature="not-base64";
  assert.throws(()=>db.append(bundle,trust,db.head().digest),/signature encoding/);
  assert.equal(db.head().sequence,0);
});
