"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {DOMAIN:CP_DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest}=
 require("../security/v200-recovery-archive-checkpoint-handoff");
const {DOMAIN,rosterGenesis,transitionPayload,transitionDigest,
 verifyWitnessHistory,verifyHistoricalHandoffs,detectHistoricalHandoffSplitView}=
 require("../security/v201-historical-archive-witness-handoffs");
const ARCHIVE="palaco-v201",A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function makeKey(){const x=generateKeyPairSync("ed25519");return {...x,pem:x.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
 const keys={a:makeKey(),b:makeKey(),c:makeKey(),d:makeKey(),rogue:makeKey()};
 const initialPins=[{id:"a",publicKeyPem:keys.a.pem},{id:"b",publicKeyPem:keys.b.pem}];
 const nextPins=[{id:"c",publicKeyPem:keys.c.pem},{id:"d",publicKeyPem:keys.d.pem}];
 const genesisTip=rosterGenesis(ARCHIVE,initialPins);
 const history={domain:DOMAIN,transitions:[]};
 const transition={epoch:1,previousRosterDigest:genesisTip,newWitnesses:nextPins,signatures:[]};
 const transitionMessage=transitionPayload(ARCHIVE,1,genesisTip,nextPins);
 for(const id of ["a","b","c","d"]){
  transition.signatures.push({witnessId:id,signature:sign(null,transitionMessage,
   keys[id].privateKey).toString("base64")});
 }
 const rosterTip=transitionDigest(transition);
 function rotate(){history.transitions.push(transition);}
 function checkpoint(sequence,archiveDigest,previousCheckpointDigest,ids=["a","b"],
  recoveryCheckpointTip=A,recipientHeads=[{id:"r1",tip:A},{id:"r2",tip:B}]){
  const record={domain:CP_DOMAIN,archiveId:ARCHIVE,sequence,archiveDigest,
   previousCheckpointDigest,recoveryCheckpointTip,recipientHeads};
  const bytes=checkpointPayload(record);
  return {record,signatures:ids.map(witnessId=>({witnessId,
   signature:sign(null,bytes,keys[witnessId].privateKey).toString("base64")}))};
 }
 const cp1=checkpoint(1,A,checkpointGenesis(ARCHIVE));
 const cp2=checkpoint(2,B,checkpointDigest(cp1),["c","d"]);
 const first={rosterEpoch:0,checkpoint:cp1},second={rosterEpoch:1,checkpoint:cp2};
 function verify(handoffs=[first,second],tip=checkpointDigest(cp2),root=rosterTip){
  return verifyHistoricalHandoffs(handoffs,history,ARCHIVE,initialPins,root,tip);
 }
 return {keys,initialPins,nextPins,genesisTip,history,transition,rosterTip,rotate,
  checkpoint,cp1,cp2,first,second,verify};
}
test("v201 checks independently anchored initial witness genesis",()=>{
 const f=setup(),r=verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.genesisTip);
 assert.equal(r.epochsChecked,1);
});
test("v201 verifies four-signature outgoing/incoming witness succession",()=>{
 const f=setup();f.rotate();
 assert.equal(verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip).epochsChecked,2);
});
test("v201 validates historical signed handoffs across witness transition",()=>{
 const f=setup();f.rotate();
 const r=f.verify();assert.equal(r.handoffsChecked,2);
 assert.equal(r.records[1].rosterEpoch,1);
});
test("v201 verifies one initial witness handoff",()=>{
 const f=setup();const r=f.verify([f.first],checkpointDigest(f.cp1),f.genesisTip);
 assert.equal(r.handoffsChecked,1);
});
test("v201 refuses missing transition signatures",()=>{
 const f=setup();f.rotate();f.transition.signatures.pop();
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/four transition signatures/);
});
test("v201 refuses forged outgoing witness approval",()=>{
 const f=setup();f.rotate();
 const bytes=transitionPayload(ARCHIVE,1,f.genesisTip,f.nextPins);
 f.transition.signatures[0].signature=sign(null,bytes,f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/transition signature mismatch/);
});
test("v201 refuses forged incoming witness approval",()=>{
 const f=setup();f.rotate();
 const bytes=transitionPayload(ARCHIVE,1,f.genesisTip,f.nextPins);
 f.transition.signatures[3].signature=sign(null,bytes,f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/transition signature mismatch/);
});
test("v201 refuses retired Ed25519 witness key reintroduction",()=>{
 const f=setup();f.rotate();f.transition.newWitnesses[0].publicKeyPem=f.keys.a.pem;
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/retired archive witness reused/);
});
test("v201 refuses retired witness ID reuse",()=>{
 const f=setup();f.rotate();f.transition.newWitnesses[0].id="a";
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/retired archive witness reused/);
});
test("v201 refuses a truncated roster against external anchor",()=>{
 const f=setup();f.rotate();f.history.transitions=[];
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/external witness roster anchor mismatch/);
});
test("v201 refuses missing predecessor digest in roster chain",()=>{
 const f=setup();f.rotate();f.transition.previousRosterDigest=Z;
 assert.throws(()=>verifyWitnessHistory(f.history,ARCHIVE,f.initialPins,f.rosterTip),/roster rollback or fork/);
});
test("v201 refuses a checkpoint signed by retired pair",()=>{
 const f=setup();f.rotate();
 const cp=f.checkpoint(2,B,checkpointDigest(f.cp1),["a","b"]);
 assert.throws(()=>f.verify([f.first,{rosterEpoch:1,checkpoint:cp}],checkpointDigest(cp)),
  /retired or untrusted checkpoint witness/);
});
test("v201 refuses forged active checkpoint signature",()=>{
 const f=setup();f.rotate();const cp=structuredClone(f.cp2);
 cp.signatures[1].signature=sign(null,checkpointPayload(cp.record),
  f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>f.verify([f.first,{rosterEpoch:1,checkpoint:cp}],checkpointDigest(cp)),
  /historical checkpoint signature mismatch/);
});
test("v201 refuses checkpoint handoff epoch rollback",()=>{
 const f=setup();f.rotate();
 const cp=f.checkpoint(3,B,checkpointDigest(f.cp2),["a","b"]);
 assert.throws(()=>f.verify([f.first,f.second,{rosterEpoch:0,checkpoint:cp}],
  checkpointDigest(cp)),/historical handoff epoch rollback/);
});
test("v201 refuses a signed checkpoint fork",()=>{
 const f=setup();f.rotate();
 const bad=f.checkpoint(2,B,Z,["c","d"]);
 assert.throws(()=>f.verify([f.first,{rosterEpoch:1,checkpoint:bad}],
  checkpointDigest(bad)),/checkpoint rollback or fork/);
});
test("v201 requires independently authenticated checkpoint tip",()=>{
 const f=setup();f.rotate();
 assert.throws(()=>f.verify([f.first],checkpointDigest(f.cp2)),/external historical checkpoint tip mismatch/);
});
test("v201 detects conflicting signed archive digest at the same sequence",()=>{
 const f=setup();f.rotate();
 const rival=f.checkpoint(2,A,checkpointDigest(f.cp1),["c","d"]);
 const r=detectHistoricalHandoffSplitView([f.first,f.second],
  [f.first,{rosterEpoch:1,checkpoint:rival}],f.history,ARCHIVE,
  f.initialPins,f.rosterTip,checkpointDigest(f.cp2),checkpointDigest(rival));
 assert.equal(r.verdict,"HISTORICAL_HANDOFF_SPLIT_VIEW_DETECTED");
 assert.equal(r.divergentSequence,2);
});
test("v201 detects conflicting recipient heads even for equal archive digest",()=>{
 const f=setup();f.rotate();
 const rival=f.checkpoint(2,B,checkpointDigest(f.cp1),["c","d"],A,
  [{id:"r1",tip:Z},{id:"r2",tip:B}]);
 const r=detectHistoricalHandoffSplitView([f.first,f.second],
  [f.first,{rosterEpoch:1,checkpoint:rival}],f.history,ARCHIVE,
  f.initialPins,f.rosterTip,checkpointDigest(f.cp2),checkpointDigest(rival));
 assert.equal(r.verdict,"HISTORICAL_HANDOFF_SPLIT_VIEW_DETECTED");
});
test("v201 detects conflicting recovery endpoint even for equal archive digest",()=>{
 const f=setup();f.rotate();
 const rival=f.checkpoint(2,B,checkpointDigest(f.cp1),["c","d"],Z);
 const r=detectHistoricalHandoffSplitView([f.first,f.second],
  [f.first,{rosterEpoch:1,checkpoint:rival}],f.history,ARCHIVE,
  f.initialPins,f.rosterTip,checkpointDigest(f.cp2),checkpointDigest(rival));
 assert.equal(r.verdict,"HISTORICAL_HANDOFF_SPLIT_VIEW_DETECTED");
});
test("v201 agrees on identical historically anchored handoff histories",()=>{
 const f=setup();f.rotate();
 const r=detectHistoricalHandoffSplitView([f.first,f.second],[f.first,f.second],
  f.history,ARCHIVE,f.initialPins,f.rosterTip,checkpointDigest(f.cp2),checkpointDigest(f.cp2));
 assert.equal(r.verdict,"NO_HISTORICAL_HANDOFF_CONFLICT_ONLY");
});
test("v201 rejects an accessor without evaluating it",()=>{
 const f=setup();f.rotate();let calls=0;
 Object.defineProperty(f.second,"rosterEpoch",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>f.verify(),/historical archive accessor forbidden/);
 assert.equal(calls,0);
});
