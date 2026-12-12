"use strict";

const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {genesis}=require("../security/v195-durable-transparency-archive");
const {DOMAIN:CP_DOMAIN,checkpointPayload,checkpointDigest,checkpointGenesis}=
 require("../security/v196-archive-checkpoint-recovery");
const {DOMAIN,genesisRoster,rotationPayload,rotationDigest,publicationPayload,
 verifyRoster,verifyRecoveryPublications,detectRecoveryPublicationSplitView}=
 require("../security/v197-historical-recovery-publication");

const ARCHIVE="palaco-v197",A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function createKeys(){const k=generateKeyPairSync("ed25519");return {...k,pem:k.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
 const keys={a:createKeys(),b:createKeys(),c:createKeys(),d:createKeys(),rogue:createKeys()};
 const initialPins=[{id:"a",publicKeyPem:keys.a.pem},{id:"b",publicKeyPem:keys.b.pem}];
 const nextPins=[{id:"c",publicKeyPem:keys.c.pem},{id:"d",publicKeyPem:keys.d.pem}];
 const initialTip=genesisRoster(ARCHIVE,initialPins);
 const history={domain:DOMAIN,transitions:[]};
 const rotation={epoch:1,previousRosterDigest:initialTip,newWitnesses:nextPins,signatures:[]};
 const rotationBody=rotationPayload(ARCHIVE,1,initialTip,nextPins);
 for(const id of ["a","b","c","d"]){
  rotation.signatures.push({witnessId:id,
   signature:sign(null,rotationBody,keys[id].privateKey).toString("base64")});
 }
 const rotationTip=rotationDigest(rotation);
 function rotate(){history.transitions.push(rotation);}
 function checkpoint(sequence,digest,previousCheckpointDigest,ids=["a","b"]){
  const record={domain:CP_DOMAIN,archiveId:ARCHIVE,sequence,archiveDigest:digest,
   previousCheckpointDigest};
  const bytes=checkpointPayload(record);
  return {record,signatures:ids.map(witnessId=>({witnessId,
   signature:sign(null,bytes,keys[witnessId].privateKey).toString("base64")}))};
 }
 function publication(cp,rosterEpoch,ids=rosterEpoch===0?["a","b"]:["c","d"]){
  const rosterDigest=rosterEpoch===0?initialTip:rotationTip;
  const bytes=publicationPayload(ARCHIVE,rosterEpoch,checkpointDigest(cp),rosterDigest);
  return {rosterEpoch,rosterDigest,checkpoint:cp,
   publisherSignatures:ids.map(witnessId=>({witnessId,
    signature:sign(null,bytes,keys[witnessId].privateKey).toString("base64")}))};
 }
 const cp0=checkpoint(0,genesis(ARCHIVE),checkpointGenesis(ARCHIVE));
 const cp1=checkpoint(1,A,checkpointDigest(cp0),["c","d"]);
 const p0=publication(cp0,0),p1=publication(cp1,1);
 function verify(publications=[p0,p1],tip=checkpointDigest(cp1),rosterTip=rotationTip){
  return verifyRecoveryPublications(publications,history,ARCHIVE,initialPins,rosterTip,tip);
 }
 return {keys,initialPins,nextPins,initialTip,history,rotation,rotationTip,rotate,
  checkpoint,publication,cp0,cp1,p0,p1,verify};
}
test("v197 accepts independently pinned genesis recovery roster",()=>{
 const f=setup();
 const r=verifyRoster(f.history,ARCHIVE,f.initialPins,f.initialTip);
 assert.equal(r.epochsChecked,1);
});
test("v197 validates dual-old dual-new four-signature succession",()=>{
 const f=setup();f.rotate();
 assert.equal(verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip).epochsChecked,2);
});
test("v197 verifies a genesis recovery publication without rotation",()=>{
 const f=setup();const r=f.verify([f.p0],checkpointDigest(f.cp0),f.initialTip);
 assert.equal(r.publicationsChecked,1);
});
test("v197 verifies historical publications over a recovery witness rotation",()=>{
 const f=setup();f.rotate();
 const r=f.verify();assert.equal(r.publicationsChecked,2);assert.equal(r.lastSequence,1);
});
test("v197 rejects a rotation missing one incoming signature",()=>{
 const f=setup();f.rotate();f.rotation.signatures.pop();
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/four rotation signatures/);
});
test("v197 rejects a forged outgoing rotation signature",()=>{
 const f=setup();f.rotate();
 f.rotation.signatures[0].signature=sign(null,
  rotationPayload(ARCHIVE,1,f.initialTip,f.nextPins),f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/rotation signature mismatch/);
});
test("v197 rejects a forged incoming rotation signature",()=>{
 const f=setup();f.rotate();
 f.rotation.signatures[3].signature=sign(null,
  rotationPayload(ARCHIVE,1,f.initialTip,f.nextPins),f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/rotation signature mismatch/);
});
test("v197 refuses reused retired witness key",()=>{
 const f=setup();f.rotate();f.rotation.newWitnesses[0].publicKeyPem=f.keys.a.pem;
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/retired recovery witness reused/);
});
test("v197 refuses reused retired witness ID",()=>{
 const f=setup();f.rotate();f.rotation.newWitnesses[0].id="a";
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/retired recovery witness reused/);
});
test("v197 refuses a truncated roster against external final anchor",()=>{
 const f=setup();f.rotate();f.history.transitions=[];
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/external recovery roster anchor mismatch/);
});
test("v197 rejects tampered predecessor roster digest",()=>{
 const f=setup();f.rotate();f.rotation.previousRosterDigest=Z;
 assert.throws(()=>verifyRoster(f.history,ARCHIVE,f.initialPins,f.rotationTip),/roster rollback or fork/);
});
test("v197 denies retired checkpoint signers after rotation",()=>{
 const f=setup();f.rotate();
 const bad=f.checkpoint(1,A,checkpointDigest(f.cp0),["a","b"]);
 const published=f.publication(bad,1);
 assert.throws(()=>f.verify([f.p0,published],checkpointDigest(bad)),/retired or untrusted recovery checkpoint signer/);
});
test("v197 denies a retired publisher after rotation",()=>{
 const f=setup();f.rotate();
 f.p1.publisherSignatures[0]={...f.p0.publisherSignatures[0]};
 assert.throws(()=>f.verify(),/retired or duplicate recovery publisher/);
});
test("v197 detects a forged recovery publication",()=>{
 const f=setup();f.rotate();
 const bytes=publicationPayload(ARCHIVE,1,checkpointDigest(f.cp1),f.rotationTip);
 f.p1.publisherSignatures[1].signature=sign(null,bytes,f.keys.rogue.privateKey).toString("base64");
 assert.throws(()=>f.verify(),/recovery publication signature mismatch/);
});
test("v197 refuses substituted publication roster digest",()=>{
 const f=setup();f.rotate();f.p1.rosterDigest=f.initialTip;
 assert.throws(()=>f.verify(),/recovery publication roster mismatch/);
});
test("v197 refuses returning to an earlier roster epoch",()=>{
 const f=setup();f.rotate();
 const extra=f.checkpoint(2,B,checkpointDigest(f.cp1),["a","b"]);
 const back=f.publication(extra,0);
 assert.throws(()=>f.verify([f.p0,f.p1,back],checkpointDigest(extra)),/recovery publication epoch rollback/);
});
test("v197 refuses a truncated publication history against pinned endpoint",()=>{
 const f=setup();f.rotate();
 assert.throws(()=>f.verify([f.p0],checkpointDigest(f.cp1)),/published recovery checkpoint mismatch/);
});
test("v197 detects two independently authenticated conflicting recovery publications",()=>{
 const f=setup();f.rotate();
 const conflicting=f.checkpoint(1,B,checkpointDigest(f.cp0),["c","d"]);
 const alternative=f.publication(conflicting,1);
 const r=detectRecoveryPublicationSplitView([f.p0,f.p1],[f.p0,alternative],
  f.history,ARCHIVE,f.initialPins,f.rotationTip,checkpointDigest(f.cp1),
  checkpointDigest(conflicting));
 assert.equal(r.verdict,"RECOVERY_PUBLICATION_SPLIT_VIEW_DETECTED");
 assert.equal(r.divergentSequence,1);
});
test("v197 validates identical recovered publication views without conflict",()=>{
 const f=setup();f.rotate();
 const r=detectRecoveryPublicationSplitView([f.p0,f.p1],[f.p0,f.p1],
  f.history,ARCHIVE,f.initialPins,f.rotationTip,checkpointDigest(f.cp1),
  checkpointDigest(f.cp1));
 assert.equal(r.verdict,"NO_RECOVERY_PUBLICATION_CONFLICT_ONLY");
});
test("v197 refuses an accessor in publication evidence without invoking it",()=>{
 const f=setup();f.rotate();let calls=0;
 Object.defineProperty(f.p1,"rosterEpoch",{enumerable:true,get(){calls++;return 1;}});
 assert.throws(()=>f.verify(),/recovery publication accessor forbidden/);
 assert.equal(calls,0);
});
