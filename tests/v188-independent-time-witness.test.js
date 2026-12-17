"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {createHash,generateKeyPairSync,sign}=require("node:crypto");
const {fingerprint,stateDigest}=require("../security/v186-signer-succession-guard");
const {eventPayload,genesisDigest}=require("../security/v187-revocation-epoch-policy");
const {DOMAIN,timePayload,timeGenesis,verifyTimeChronology}=require("../security/v188-independent-time-witness");

const Z="0".repeat(64),A="a".repeat(64),B="b".repeat(64);
const ED="PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1";
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function keys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const founder=keys(),witness=keys(),clock=keys(),rogue=keys();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:"PALACO-INDUSTRIE/v186/trusted-signer-succession/1",initialId:"founder",
    initialPublicKeyPem:founder.pem,transitions:[]};
  const successionTip=stateDigest(root.initialId,root.initialFingerprint,[]);
  const policy={domain:ED,witnessPublicKeyPem:witness.pem,events:[]};
  let eventTip=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem));
  const timeline={domain:DOMAIN,timeWitnessPublicKeyPem:clock.pem,stamps:[]};
  let timeTip=timeGenesis(eventTip,successionTip,fingerprint(clock.pem));
  const bounds={notBeforeMs:1700000000000,notAfterMs:1800000000000};
  function add(kind,ms,historyDigest=kind==="revoke"?Z:A){
    const epoch=policy.events.length+1,prev=eventTip;
    const event=eventPayload(epoch,kind,"founder",historyDigest,prev);
    const signature=sign(null,event,witness.privateKey).toString("base64");
    policy.events.push({epoch,kind,signerId:"founder",historyDigest,previousDigest:prev,signature});
    eventTip=hash([ED,"EVENT",prev,event.toString("base64"),signature]);
    const oldTimeTip=timeTip;
    const payload=timePayload(epoch,ms,eventTip,successionTip,oldTimeTip);
    const timeSignature=sign(null,payload,clock.privateKey).toString("base64");
    timeline.stamps.push({epoch,unixMs:ms,eventDigest:eventTip,successionDigest:successionTip,
      previousDigest:oldTimeTip,signature:timeSignature});
    timeTip=hash([DOMAIN,"STAMP",oldTimeTip,payload.toString("base64"),timeSignature]);
  }
  function verify(tip=timeTip,b=bounds){
    return verifyTimeChronology(timeline,policy,register,root,successionTip,witness.pem,
      eventTip,clock.pem,tip,b);
  }
  return {founder,witness,clock,rogue,root,register,policy,timeline,bounds,add,verify,
    get eventTip(){return eventTip;},get timeTip(){return timeTip;},successionTip};
}
test("v188 validates empty independently anchored time chain",()=>{
  const f=setup();assert.equal(f.verify().stampsChecked,0);
});
test("v188 validates single independently witnessed attestation time",()=>{
  const f=setup();f.add("attest",1700000001000);
  assert.equal(f.verify().lastClaimedUnixMs,1700000001000);
});
test("v188 validates ordered attest and revoke epochs",()=>{
  const f=setup();f.add("attest",1700000001000);f.add("revoke",1700000002000);
  assert.equal(f.verify().stampsChecked,2);
});
test("v188 rejects duplicate wall clock time",()=>{
  const f=setup();f.add("attest",1700000001000);f.add("revoke",1700000001000);
  assert.throws(()=>f.verify(),/nonmonotonic time/);
});
test("v188 rejects reversed wall clock times",()=>{
  const f=setup();f.add("attest",1700000002000);f.add("revoke",1700000001000);
  assert.throws(()=>f.verify(),/nonmonotonic time/);
});
test("v188 rejects time outside independently supplied bounds",()=>{
  const f=setup();f.add("attest",1700000001000);
  assert.throws(()=>f.verify(f.timeTip,{notBeforeMs:1700000002000,notAfterMs:1800000000000}),/untrusted or nonmonotonic/);
});
test("v188 rejects inverted trusted bounds",()=>{
  const f=setup();assert.throws(()=>f.verify(f.timeTip,{notBeforeMs:10,notAfterMs:9}),/inverted trusted/);
});
test("v188 rejects altered timestamp even when original signature remains",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps[0].unixMs++;
  assert.throws(()=>f.verify(),/signature mismatch/);
});
test("v188 rejects tampered witness signature",()=>{
  const f=setup();f.add("attest",1700000001000);
  const old=f.timeline.stamps[0].signature;
  f.timeline.stamps[0].signature=(old[0]==="A"?"B":"A")+old.slice(1);
  assert.throws(()=>f.verify(),/signature mismatch/);
});
test("v188 rejects a missing final timestamp",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps=[];
  assert.throws(()=>f.verify(),/missing or surplus/);
});
test("v188 rejects a truncated timeline against authenticated tip",()=>{
  const f=setup();f.add("attest",1700000001000);
  const tip=f.timeTip;
  f.timeline.stamps[0].previousDigest=Z;
  assert.throws(()=>f.verify(tip),/time sequence rollback/);
});
test("v188 rejects witness key substitution",()=>{
  const f=setup();f.timeline.timeWitnessPublicKeyPem=f.rogue.pem;
  assert.throws(()=>f.verify(),/time witness substitution/);
});
test("v188 rejects using the v187 policy witness as time witness",()=>{
  const f=setup();f.timeline.timeWitnessPublicKeyPem=f.witness.pem;
  assert.throws(()=>verifyTimeChronology(f.timeline,f.policy,f.register,f.root,
    f.successionTip,f.witness.pem,f.eventTip,f.witness.pem,f.timeTip,f.bounds),/must be independent/);
});
test("v188 rejects cross-register event digest substitution",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps[0].eventDigest=B;
  assert.throws(()=>f.verify(),/cross-register chronology/);
});
test("v188 rejects changed signer succession anchor",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps[0].successionDigest=A;
  assert.throws(()=>f.verify(),/cross-register chronology/);
});
test("v188 rejects wrong separately authenticated time tip",()=>{
  const f=setup();f.add("attest",1700000001000);
  assert.throws(()=>f.verify(Z),/end anchor mismatch/);
});
test("v188 rejects missing timestamp epoch",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps[0].epoch=2;
  assert.throws(()=>f.verify(),/time sequence rollback/);
});
test("v188 rejects unknown fields in signed timestamp",()=>{
  const f=setup();f.add("attest",1700000001000);f.timeline.stamps[0].approved=true;
  assert.throws(()=>f.verify(),/evidence shape/);
});
test("v188 refuses accessor timestamp before invoking accessor",()=>{
  const f=setup();f.add("attest",1700000001000);let calls=0;
  Object.defineProperty(f.timeline.stamps[0],"unixMs",{enumerable:true,get(){calls++;return 1700000001000;}});
  assert.throws(()=>f.verify(),/accessors forbidden/);
  assert.equal(calls,0);
});
test("v188 rejects untrusted chronology with an invalid policy witness event",()=>{
  const f=setup();f.add("attest",1700000001000);
  f.policy.events[0].historyDigest=B;
  assert.throws(()=>f.verify(),/witness signature mismatch/);
});
