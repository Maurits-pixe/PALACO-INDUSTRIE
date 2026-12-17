"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {createHash,generateKeyPairSync,sign}=require("node:crypto");
const {fingerprint,stateDigest}=require("../security/v186-signer-succession-guard");
const {eventPayload,genesisDigest}=require("../security/v187-revocation-epoch-policy");
const {timePayload,timeGenesis}=require("../security/v188-independent-time-witness");
const {DOMAIN,timelineDigest,incidentPayload,receiptPayload,verifyIncidentHandoff}=
  require("../security/v190-signed-equivocation-handoff");
const ED="PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1";
const TD="PALACO-INDUSTRIE/v188/independent-time-witness/1";
const Z="0".repeat(64),A="a".repeat(64);
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function keys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const founder=keys(),witness=keys(),clock=keys(),investigator=keys(),
    reviewerA=keys(),reviewerB=keys(),rogue=keys();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:"PALACO-INDUSTRIE/v186/trusted-signer-succession/1",
    initialId:"founder",initialPublicKeyPem:founder.pem,transitions:[]};
  const successionTip=stateDigest(root.initialId,root.initialFingerprint,[]);
  let eventTip=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem));
  const e=eventPayload(1,"attest","founder",A,eventTip);
  const eventSignature=sign(null,e,witness.privateKey).toString("base64");
  const policy={domain:ED,witnessPublicKeyPem:witness.pem,events:[{
    epoch:1,kind:"attest",signerId:"founder",historyDigest:A,
    previousDigest:eventTip,signature:eventSignature
  }]};
  eventTip=hash([ED,"EVENT",eventTip,e.toString("base64"),eventSignature]);
  function view(unixMs){
    const previousDigest=timeGenesis(genesisDigest(root.initialFingerprint,root.initialId,
      fingerprint(witness.pem)),successionTip,fingerprint(clock.pem));
    const payload=timePayload(1,unixMs,eventTip,successionTip,previousDigest);
    const signature=sign(null,payload,clock.privateKey).toString("base64");
    const timeline={domain:TD,timeWitnessPublicKeyPem:clock.pem,
      stamps:[{epoch:1,unixMs,eventDigest:eventTip,successionDigest:successionTip,
        previousDigest,signature}]};
    const trustedTimeTip=hash([TD,"STAMP",previousDigest,payload.toString("base64"),signature]);
    return {timeline,trustedTimeTip};
  }
  const left=view(1700000001000),right=view(1700000001200);
  const record={domain:DOMAIN,observerId:"clock",divergentEpoch:1,
    leftTimeTip:left.trustedTimeTip,rightTimeTip:right.trustedTimeTip,
    leftTimelineDigest:timelineDigest(left.timeline),
    rightTimelineDigest:timelineDigest(right.timeline)};
  const trust={policy,register,root,successionTip,policyWitnessPem:witness.pem,
    policyWitnessTip:eventTip,
    leftPin:{id:"clock",publicKeyPem:clock.pem,trustedTimeTip:left.trustedTimeTip},
    rightPin:{id:"clock",publicKeyPem:clock.pem,trustedTimeTip:right.trustedTimeTip},
    bounds:{notBeforeMs:1700000000000,notAfterMs:1800000000000},
    investigatorPublicKeyPem:investigator.pem,
    reviewers:[{id:"A",publicKeyPem:reviewerA.pem},{id:"B",publicKeyPem:reviewerB.pem}]};
  const bundle={record,leftTimeline:left.timeline,rightTimeline:right.timeline,
    investigatorSignature:"",receipts:[]};
  function resign(){
    const payload=incidentPayload(bundle.record);
    bundle.investigatorSignature=sign(null,payload,investigator.privateKey).toString("base64");
    const digest=createHash("sha256").update(payload).digest("hex");
    bundle.receipts=[
      {reviewerId:"A",incidentDigest:digest,
        signature:sign(null,receiptPayload(digest,"A"),reviewerA.privateKey).toString("base64")},
      {reviewerId:"B",incidentDigest:digest,
        signature:sign(null,receiptPayload(digest,"B"),reviewerB.privateKey).toString("base64")}
    ];
  }
  resign();
  return {bundle,trust,resign,left,right,rogue,clock,reviewerA,reviewerB};
}
test("v190 validates independently signed incident and two reviewer receipts",()=>{
  const f=setup(),result=verifyIncidentHandoff(f.bundle,f.trust);
  assert.equal(result.verdict,"SIGNED_EQUIVOCATION_HANDOFF_ONLY");
  assert.equal(result.receiptsChecked,2);assert.equal(result.divergentEpoch,1);
});
test("v190 rejects matching publications without an incident",()=>{
  const f=setup();f.bundle.rightTimeline=f.bundle.leftTimeline;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/time register rollback|no verified equivocation/);
});
test("v190 rejects altered incident divergent epoch",()=>{
  const f=setup();f.bundle.record.divergentEpoch=2;f.resign();
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/does not bind/);
});
test("v190 rejects incident referring to alternate witness tip",()=>{
  const f=setup();f.bundle.record.rightTimeTip=Z;f.resign();
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/does not bind/);
});
test("v190 rejects tampered historical publication",()=>{
  const f=setup();f.bundle.rightTimeline.stamps[0].unixMs++;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/signature mismatch/);
});
test("v190 rejects missing reviewer receipt",()=>{
  const f=setup();f.bundle.receipts.pop();
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/exactly two/);
});
test("v190 rejects duplicate reviewer receipts",()=>{
  const f=setup();f.bundle.receipts[1]={...f.bundle.receipts[0]};
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/duplicate receipt reviewer/);
});
test("v190 rejects reviewer signature substitution",()=>{
  const f=setup();f.bundle.receipts[1].signature=
    sign(null,receiptPayload(f.bundle.receipts[1].incidentDigest,"B"),f.rogue.privateKey).toString("base64");
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/reviewer signature mismatch/);
});
test("v190 rejects replayed reviewer receipt from another incident",()=>{
  const f=setup();f.bundle.receipts[0].incidentDigest=Z;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/receipt incident digest mismatch/);
});
test("v190 rejects investigator signature substitution",()=>{
  const f=setup();f.bundle.investigatorSignature=
    sign(null,incidentPayload(f.bundle.record),f.rogue.privateKey).toString("base64");
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/investigator signature mismatch/);
});
test("v190 rejects investigator reused as reviewer",()=>{
  const f=setup();f.trust.reviewers[0].publicKeyPem=f.trust.investigatorPublicKeyPem;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/distinct independent/);
});
test("v190 rejects duplicate reviewer public keys",()=>{
  const f=setup();f.trust.reviewers[1].publicKeyPem=f.trust.reviewers[0].publicKeyPem;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/distinct independent/);
});
test("v190 rejects key shared with time witness",()=>{
  const f=setup();f.trust.reviewers[0].publicKeyPem=f.clock.pem;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/distinct independent/);
});
test("v190 rejects wrong independently trusted observer end tip",()=>{
  const f=setup();f.trust.leftPin.trustedTimeTip=Z;
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/end anchor mismatch/);
});
test("v190 rejects extra unrecognized incident fields",()=>{
  const f=setup();f.bundle.record.authorization="GO";
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/evidence schema/);
});
test("v190 refuses accessor without evaluating it",()=>{
  const f=setup();let calls=0;
  Object.defineProperty(f.bundle.record,"observerId",{enumerable:true,get(){calls++;return "clock";}});
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/accessor forbidden/);
  assert.equal(calls,0);
});
test("v190 detects a receipt bound to wrong reviewer name",()=>{
  const f=setup();f.bundle.receipts[1].reviewerId="wrong";
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/untrusted or duplicate/);
});
test("v190 refuses unknown reviewer roster additional entry",()=>{
  const f=setup();f.trust.reviewers.push({id:"C",publicKeyPem:f.rogue.pem});
  assert.throws(()=>verifyIncidentHandoff(f.bundle,f.trust),/exactly two/);
});
