"use strict";

const test=require("node:test");
const assert=require("node:assert/strict");
const {createHash,generateKeyPairSync,sign}=require("node:crypto");
const {fingerprint,stateDigest}=require("../security/v186-signer-succession-guard");
const {eventPayload,genesisDigest}=require("../security/v187-revocation-epoch-policy");
const {timePayload,timeGenesis}=require("../security/v188-independent-time-witness");
const {DOMAIN,verifyObserverQuorum,detectObserverEquivocation}=
  require("../security/v189-multi-observer-consistency");

const ED="PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1";
const TD="PALACO-INDUSTRIE/v188/independent-time-witness/1";
const Z="0".repeat(64),A="a".repeat(64);
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function keys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const founder=keys(),witness=keys(),alice=keys(),bob=keys(),third=keys();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:"PALACO-INDUSTRIE/v186/trusted-signer-succession/1",initialId:"founder",
    initialPublicKeyPem:founder.pem,transitions:[]};
  const successionTip=stateDigest(root.initialId,root.initialFingerprint,[]);
  const policy={domain:ED,witnessPublicKeyPem:witness.pem,events:[]};
  let eventTip=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem));
  const bounds={notBeforeMs:1700000000000,notAfterMs:1800000000000};
  const events=[];
  function appendEpoch(kind="attest"){
    const epoch=events.length+1,historyDigest=kind==="revoke"?Z:A,prev=eventTip;
    const payload=eventPayload(epoch,kind,"founder",historyDigest,prev);
    const signature=sign(null,payload,witness.privateKey).toString("base64");
    policy.events.push({epoch,kind,signerId:"founder",historyDigest,previousDigest:prev,signature});
    eventTip=hash([ED,"EVENT",prev,payload.toString("base64"),signature]);
    events.push(eventTip);
  }
  appendEpoch();
  function timeline(actor,times=events.map((_,i)=>1700000001000+i*2000)){
    let tip=timeGenesis(genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witness.pem)),
      successionTip,fingerprint(actor.pem));
    const stamps=[];
    for(let i=0;i<times.length;i++){
      const payload=timePayload(i+1,times[i],events[i],successionTip,tip);
      const signature=sign(null,payload,actor.privateKey).toString("base64");
      stamps.push({epoch:i+1,unixMs:times[i],eventDigest:events[i],
        successionDigest:successionTip,previousDigest:tip,signature});
      tip=hash([TD,"STAMP",tip,payload.toString("base64"),signature]);
    }
    return {value:{domain:TD,timeWitnessPublicKeyPem:actor.pem,stamps},tip};
  }
  function fixture(tA=timeline(alice),tB=timeline(bob)){
    return {bundle:{domain:DOMAIN,observers:[{id:"alice",timeline:tA.value},{id:"bob",timeline:tB.value}]},
      pinned:[{id:"alice",publicKeyPem:alice.pem,trustedTimeTip:tA.tip},
        {id:"bob",publicKeyPem:bob.pem,trustedTimeTip:tB.tip}]};
  }
  function run(f,skew=1000){return verifyObserverQuorum(f.bundle,policy,register,root,successionTip,
    witness.pem,eventTip,f.pinned,bounds,skew);}
  function compare(t1,t2){
    return detectObserverEquivocation(t1.value,t2.value,policy,register,root,successionTip,
      witness.pem,eventTip,{id:"alice",publicKeyPem:alice.pem,trustedTimeTip:t1.tip},
      {id:"alice",publicKeyPem:alice.pem,trustedTimeTip:t2.tip},bounds);
  }
  return {founder,witness,alice,bob,third,policy,register,root,successionTip,bounds,appendEpoch,
    timeline,fixture,run,compare,get eventTip(){return eventTip;}};
}
test("v189 independently pinned two witness views agree",()=>{
  const f=setup(),result=f.run(f.fixture());assert.equal(result.verdict,"MULTI_OBSERVER_CONSISTENCY_ONLY");
  assert.equal(result.observersChecked,2);assert.equal(result.epochsChecked,1);
});
test("v189 independently signed times within accepted skew",()=>{
  const f=setup();const a=f.timeline(f.alice,[1700000001000]),b=f.timeline(f.bob,[1700000001500]);
  assert.equal(f.run(f.fixture(a,b),500).maximumAcceptedSkewMs,500);
});
test("v189 rejects signed mutually inconsistent claimed times",()=>{
  const f=setup();const a=f.timeline(f.alice,[1700000001000]),b=f.timeline(f.bob,[1700000003000]);
  assert.throws(()=>f.run(f.fixture(a,b)),/time disagreement/);
});
test("v189 disallows one observer pretending to be quorum",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers.pop();v.pinned.pop();
  assert.throws(()=>f.run(v),/at least two observers/);
});
test("v189 rejects duplicate pinned witness key",()=>{
  const f=setup(),v=f.fixture();
  v.pinned[1].publicKeyPem=f.alice.pem;
  assert.throws(()=>f.run(v),/nonindependent observer/);
});
test("v189 refuses witness used by policy itself",()=>{
  const f=setup(),v=f.fixture();v.pinned[1].publicKeyPem=f.witness.pem;
  assert.throws(()=>f.run(v),/nonindependent observer/);
});
test("v189 rejects duplicate observer identity",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers[1].id="alice";
  assert.throws(()=>f.run(v),/observer substitution or duplicate/);
});
test("v189 rejects unpinned unexpected observer",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers[1].id="stranger";
  assert.throws(()=>f.run(v),/observer substitution or duplicate/);
});
test("v189 rejects time witness substitution in signed timeline",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers[0].timeline.timeWitnessPublicKeyPem=f.third.pem;
  assert.throws(()=>f.run(v),/time witness substitution/);
});
test("v189 rejects a stale independently supplied terminal tip",()=>{
  const f=setup(),v=f.fixture();v.pinned[0].trustedTimeTip=Z;
  assert.throws(()=>f.run(v),/end anchor mismatch/);
});
test("v189 refuses signature forgery",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers[0].timeline.stamps[0].unixMs++;
  assert.throws(()=>f.run(v),/signature mismatch/);
});
test("v189 verifies multi-epoch cross-observer chronology",()=>{
  const f=setup();f.appendEpoch("revoke");
  const result=f.run(f.fixture());assert.equal(result.epochsChecked,2);
});
test("v189 detects split view by same pinned observer with valid independent tips",()=>{
  const f=setup(),a=f.timeline(f.alice,[1700000001000]),b=f.timeline(f.alice,[1700000001200]);
  const result=f.compare(a,b);
  assert.equal(result.verdict,"OBSERVER_EQUIVOCATION_DETECTED");assert.equal(result.divergentEpoch,1);
});
test("v189 accepts matching signed view of same observer",()=>{
  const f=setup(),a=f.timeline(f.alice);
  const result=f.compare(a,a);assert.equal(result.verdict,"SAME_OBSERVER_VIEW_ONLY");
});
test("v189 rejects split-view comparison with different observer key",()=>{
  const f=setup(),a=f.timeline(f.alice),b=f.timeline(f.bob);
  assert.throws(()=>f.compare(a,b),/time witness substitution/);
});
test("v189 detects split view at second epoch",()=>{
  const f=setup();f.appendEpoch("revoke");
  const a=f.timeline(f.alice,[1700000001000,1700000003000]);
  const b=f.timeline(f.alice,[1700000001000,1700000003200]);
  assert.equal(f.compare(a,b).divergentEpoch,2);
});
test("v189 invalid accepted skew is denied",()=>{
  const f=setup();assert.throws(()=>f.run(f.fixture(),-1),/invalid externally accepted clock skew/);
});
test("v189 refuses extra observer fields",()=>{
  const f=setup(),v=f.fixture();v.bundle.observers[0].authorized=true;
  assert.throws(()=>f.run(v),/evidence shape/);
});
test("v189 rejects accessor observer ID without evaluating it",()=>{
  const f=setup(),v=f.fixture();let count=0;
  Object.defineProperty(v.bundle.observers[0],"id",{enumerable:true,get(){count++;return "alice";}});
  assert.throws(()=>f.run(v),/accessors forbidden/);
  assert.equal(count,0);
});
