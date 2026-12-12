"use strict";

const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {payload,checkpointHash,rootCheckpointDigest}=require("../security/v192-independent-checkpoint-witness");
const {genesis}=require("../security/v191-durable-incident-registry");
const {DOMAIN,genesisRosterDigest,transitionPayload,transitionDigest,publicationPayload,
  verifyRosterHistory,verifyCheckpointPublications,detectPublishedSplitView}=
  require("../security/v193-historical-witness-publication");

const ID="palaco-v193",A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function makeKey(){const x=generateKeyPairSync("ed25519");return {...x,pem:x.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const k={a:makeKey(),b:makeKey(),c:makeKey(),d:makeKey(),rogue:makeKey()};
  const original=[{id:"a",publicKeyPem:k.a.pem},{id:"b",publicKeyPem:k.b.pem}];
  const next=[{id:"c",publicKeyPem:k.c.pem},{id:"d",publicKeyPem:k.d.pem}];
  const genesisTip=genesisRosterDigest(ID,original);
  const history={domain:DOMAIN,transitions:[]};
  const transition={epoch:1,previousDigest:genesisTip,newWitnesses:next,signatures:[]};
  const rotationBytes=transitionPayload(1,ID,genesisTip,next);
  for(const name of ["a","b","c","d"]){
    transition.signatures.push({witnessId:name,
      signature:sign(null,rotationBytes,k[name].privateKey).toString("base64")});
  }
  const rosterTip=transitionDigest(transition);
  function checkpoint(sequence,digest,prev,who=["a","b"]){
    const record={domain:"PALACO-INDUSTRIE/v192/incident-checkpoint-witness/1",
      registryId:ID,sequence,registryDigest:digest,previousCheckpointDigest:prev};
    const bytes=payload(record);
    return {record,signatures:who.map(id=>({witnessId:id,
      signature:sign(null,bytes,k[id].privateKey).toString("base64")}))};
  }
  function publication(cp,epoch,who,rosterDigest=epoch===0?genesisTip:rosterTip){
    const bytes=publicationPayload(epoch,checkpointHash(cp),ID,rosterDigest);
    return {epoch,rosterDigest,checkpoint:cp,
      publisherSignatures:who.map(id=>({witnessId:id,
        signature:sign(null,bytes,k[id].privateKey).toString("base64")}))};
  }
  const cp0=checkpoint(0,genesis(ID),rootCheckpointDigest(ID));
  const cp1=checkpoint(1,A,checkpointHash(cp0),["c","d"]);
  const p0=publication(cp0,0,["a","b"]);
  const p1=publication(cp1,1,["c","d"]);
  function goodHistory(){history.transitions.push(transition);}
  function check(list=[p0,p1],tip=checkpointHash(cp1),trustedRosterTip=rosterTip){
    return verifyCheckpointPublications(list,history,ID,original,trustedRosterTip,tip);
  }
  return {k,original,next,history,transition,genesisTip,rosterTip,
    cp0,cp1,p0,p1,checkpoint,publication,goodHistory,check};
}
test("v193 independently anchored initial witness roster is valid",()=>{
  const f=setup(),result=verifyRosterHistory(f.history,ID,f.original,f.genesisTip);
  assert.equal(result.epochsChecked,1);
});
test("v193 requires all four rotation signatures",()=>{
  const f=setup();f.goodHistory();f.transition.signatures.pop();
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/four independent/);
});
test("v193 accepts dual-old dual-new signer rotation",()=>{
  const f=setup();f.goodHistory();
  assert.equal(verifyRosterHistory(f.history,ID,f.original,f.rosterTip).epochsChecked,2);
});
test("v193 rejects forged incoming witness signature",()=>{
  const f=setup();f.goodHistory();
  const bytes=transitionPayload(1,ID,f.genesisTip,f.next);
  f.transition.signatures[3].signature=sign(null,bytes,f.k.rogue.privateKey).toString("base64");
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/rotation signature mismatch/);
});
test("v193 rejects forged retired witness signature",()=>{
  const f=setup();f.goodHistory();
  const bytes=transitionPayload(1,ID,f.genesisTip,f.next);
  f.transition.signatures[0].signature=sign(null,bytes,f.k.rogue.privateKey).toString("base64");
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/rotation signature mismatch/);
});
test("v193 refuses repeated witness identity across roster epochs",()=>{
  const f=setup();f.goodHistory();f.transition.newWitnesses[0].id="a";
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/retired witness ID or key reused/);
});
test("v193 refuses retired public key reused with fresh identity",()=>{
  const f=setup();f.goodHistory();f.transition.newWitnesses[0].publicKeyPem=f.k.a.pem;
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/retired witness ID or key reused/);
});
test("v193 refuses truncated roster history with independently pinned latest tip",()=>{
  const f=setup();f.goodHistory();f.history.transitions=[];
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/external roster end anchor mismatch/);
});
test("v193 rejects wrong predecessor and rollback",()=>{
  const f=setup();f.goodHistory();f.transition.previousDigest=Z;
  assert.throws(()=>verifyRosterHistory(f.history,ID,f.original,f.rosterTip),/roster epoch rollback/);
});
test("v193 verifies genesis checkpoint publication against initial roster",()=>{
  const f=setup();
  const r=f.check([f.p0],checkpointHash(f.cp0),f.genesisTip);
  assert.equal(r.publicationsChecked,1);
});
test("v193 verifies historical publications across roster rotation",()=>{
  const f=setup();f.goodHistory();
  const r=f.check();
  assert.equal(r.publicationsChecked,2);
  assert.equal(r.lastRosterEpoch,1);
  assert.equal(r.lastSequence,1);
});
test("v193 refuses retired witness signing after roster rotation",()=>{
  const f=setup();f.goodHistory();
  const badCp=f.checkpoint(1,A,checkpointHash(f.cp0),["a","b"]);
  const badPub=f.publication(badCp,1,["c","d"]);
  assert.throws(()=>f.check([f.p0,badPub],checkpointHash(badCp)),/retired or untrusted checkpoint witness/);
});
test("v193 refuses publisher that is not in active roster",()=>{
  const f=setup();f.goodHistory();
  f.p1.publisherSignatures[0]={...f.p0.publisherSignatures[0]};
  assert.throws(()=>f.check(),/retired or duplicate publisher/);
});
test("v193 refuses a forged signed publication",()=>{
  const f=setup();f.goodHistory();
  const data=publicationPayload(1,checkpointHash(f.cp1),ID,f.rosterTip);
  f.p1.publisherSignatures[1].signature=sign(null,data,f.k.rogue.privateKey).toString("base64");
  assert.throws(()=>f.check(),/publication signature mismatch/);
});
test("v193 refuses a publication with a false roster epoch",()=>{
  const f=setup();f.goodHistory();
  f.p1.epoch=0;
  assert.throws(()=>f.check(),/publication roster digest mismatch/);
});
test("v193 refuses a rollback to earlier roster after publication",()=>{
  const f=setup();f.goodHistory();
  const extra=f.checkpoint(2,B,checkpointHash(f.cp1),["a","b"]);
  const pub=f.publication(extra,0,["a","b"]);
  assert.throws(()=>f.check([f.p0,f.p1,pub],checkpointHash(extra)),/publication roster rollback/);
});
test("v193 refuses truncated checkpoint publications against externally pinned tip",()=>{
  const f=setup();f.goodHistory();
  assert.throws(()=>f.check([f.p0],checkpointHash(f.cp1)),/checkpoint publication tip mismatch/);
});
test("v193 detects competing independently anchored signed publications",()=>{
  const f=setup();f.goodHistory();
  const alternative=f.checkpoint(1,B,checkpointHash(f.cp0),["c","d"]);
  const other=f.publication(alternative,1,["c","d"]);
  const result=detectPublishedSplitView([f.p0,f.p1],[f.p0,other],f.history,ID,
    f.original,f.rosterTip,checkpointHash(f.cp1),checkpointHash(alternative));
  assert.equal(result.verdict,"PUBLISHED_SPLIT_VIEW_DETECTED");
  assert.equal(result.divergentSequence,1);
});
test("v193 compares identical signed publications as consistent",()=>{
  const f=setup();f.goodHistory();
  const r=detectPublishedSplitView([f.p0,f.p1],[f.p0,f.p1],f.history,ID,
    f.original,f.rosterTip,checkpointHash(f.cp1),checkpointHash(f.cp1));
  assert.equal(r.verdict,"NO_PUBLISHED_SPLIT_VIEW_ONLY");
});
test("v193 refuses accessor publication before reading its value",()=>{
  const f=setup();f.goodHistory();let calls=0;
  Object.defineProperty(f.p1,"epoch",{enumerable:true,get(){calls++;return 1;}});
  assert.throws(()=>f.check(),/publication accessor forbidden/);
  assert.equal(calls,0);
});
