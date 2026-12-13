"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {open}=require("../security/v280-parser-recovery-ledger-reopening-challenge-registry");
const {inspect}=require("../security/v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const {DOMAIN,GENESIS,payload,rosterDigest,audit}=require("../security/v280-parser-recovery-ledger-reopening-checkpoint-witness-rotation");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
function witness(id,key=crypto.generateKeyPairSync("ed25519")){
 return {id,key,pin:{id,publicKeyPem:key.publicKey.export({type:"spki",format:"pem"})}};
}
const pins=ws=>ws.map(w=>w.pin);
const sign=(ws,r)=>ws.map(w=>({witnessId:w.id,signature:crypto.sign(null,payload(r),w.key.privateKey).toString("base64")}));
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-reopening-rotation-")),file=path.join(dir,"registry.sqlite"),registry=open(file);
 t.after(()=>{registry.close();fs.rmSync(dir,{recursive:true,force:true});});
 const a=witness("a"),b=witness("b"),c=witness("c"),d=witness("d"),e=witness("e");
 const initial=[a,b],middle=[b,c],final=[c,d],registryId=hash("registry");
 const initialPin=rosterDigest(pins(initial)),checkpoint=inspect(file).checkpointDigest;
 function transition(old,next,revision,previousDigest,changes={}){
  const record={registryId,revision,previousDigest,checkpointDigest:checkpoint,previousRosterDigest:rosterDigest(pins(old)),nextRosterDigest:rosterDigest(pins(next)),...changes};
  return {record,nextPins:pins(next),previousSignatures:sign(old,record),nextSignatures:sign(next,record)};
 }
 const first=transition(initial,middle,1,GENESIS),second=transition(middle,final,2,hash(payload(first.record)));
 const history=[first,second],head=hash(payload(second.record));
 const check=(h=history,revision=2,end=head,p=pins(initial),pin=initialPin)=>audit(file,registryId,p,pin,h,revision,end);
 return {a,b,c,d,e,initial,middle,final,registry,initialPin,registryId,checkpoint,transition,history,head,check};
}
test("partial rotations preserve signed historical continuity and explicit denial",t=>{
 const f=fixture(t),v=f.check();
 assert.equal(v.verdict,"ANCHORED_REOPENING_WITNESS_ROTATION_HISTORY_ONLY");assert.equal(v.revision,2);
 assert.equal(v.headDigest,f.head);assert.equal(v.currentRosterDigest,rosterDigest(pins(f.final)));
 assert.equal(v.retiredKeysChecked,2);assert.equal(v.transitionSignaturesChecked,8);
 assert.equal(v.retiredKeyNonReintroductionVerified,true);assert.ok(Object.isFrozen(v));
 for(const k of ["externalAnchorIndependentlyAuthenticated","databaseRollbackProtectionVerified","historicalStateTransitionsIndependentlyVerified","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");
});
test("complete rotation accepts four distinct signing keys",t=>{
 const f=fixture(t),e=f.transition(f.initial,f.final,1,GENESIS),v=f.check([e],1,hash(payload(e.record)));
 assert.equal(v.retiredKeysChecked,2);assert.equal(v.transitionSignaturesChecked,4);
});
test("retired key reintroduction rejected despite valid old and new signatures",t=>{
 const f=fixture(t),e=f.transition(f.final,[f.d,f.a],3,f.head);
 assert.throws(()=>f.check([...f.history,e],3,hash(payload(e.record))),/DENY: retired rotation key reintroduced/);
});
test("retired key under renamed identity still rejected",t=>{
 const f=fixture(t),renamed=witness("renamed-a",f.a.key),e=f.transition(f.final,[f.d,renamed],3,f.head);
 assert.throws(()=>f.check([...f.history,e],3,hash(payload(e.record))),/DENY: retired rotation key reintroduced/);
});
for(const role of ["previousSignatures","nextSignatures"]){
 test(role+" requires both witnesses",t=>{
  const f=fixture(t),e=f.history[1],bad={...e,[role]:e[role].slice(0,1)};
  assert.throws(()=>f.check([f.history[0],bad]),/DENY: invalid rotation array budget/);
 });
 test(role+" rejects duplicate signer",t=>{
  const f=fixture(t),e=f.history[1],bad={...e,[role]:[e[role][0],e[role][0]]};
  assert.throws(()=>f.check([f.history[0],bad]),/DENY: invalid rotation signature/);
 });
 test(role+" rejects mutated signature",t=>{
  const f=fixture(t),e=f.history[1],sig=Buffer.from(e[role][0].signature,"base64");sig[0]^=1;
  const bad={...e,[role]:[{...e[role][0],signature:sig.toString("base64")},e[role][1]]};
  assert.throws(()=>f.check([f.history[0],bad]),/DENY: rotation signature mismatch/);
 });
}
for(const [field,value] of [["registryId",hash("foreign")],["revision",3],["previousDigest",hash("foreign predecessor")],["previousRosterDigest",hash("foreign old roster")],["nextRosterDigest",hash("foreign new roster")]]){
 test("resigned incorrect "+field+" rejected",t=>{
  const f=fixture(t),e=f.transition(f.middle,f.final,2,hash(payload(f.history[0].record)),{[field]:value});
  assert.throws(()=>f.check([f.history[0],e],2,hash(payload(e.record))),/DENY: rotation transition binding mismatch/);
 });
}
test("alternate valid rotation fork rejected against retained head",t=>{
 const f=fixture(t),e=f.transition(f.middle,[f.c,f.e],2,hash(payload(f.history[0].record)));
 assert.throws(()=>f.check([f.history[0],e]),/DENY: rotation head anchor mismatch/);
});
test("historical truncation denied against current revision",t=>{
 const f=fixture(t);assert.throws(()=>f.check(f.history.slice(0,1)),/DENY: rotation revision anchor mismatch/);
});
test("alternate genesis roster denied by retained pin",t=>{
 const f=fixture(t);assert.throws(()=>f.check(f.history,2,f.head,pins(f.middle)),/DENY: initial rotation roster anchor mismatch/);
});
test("duplicate key with different witness id denied",t=>{
 const f=fixture(t);assert.throws(()=>rosterDigest(pins([f.a,witness("alias",f.a.key)])),/DENY: duplicate rotation witness key/);
});
test("roster and signature ordering preserve canonical result",t=>{
 const f=fixture(t),h=f.history.map(e=>({...e,nextPins:[...e.nextPins].reverse(),previousSignatures:[...e.previousSignatures].reverse(),nextSignatures:[...e.nextSignatures].reverse()}));
 assert.deepEqual(f.check(h,2,f.head,pins([...f.initial].reverse())),f.check());
});
test("payload is canonical and domain separated",t=>{
 const f=fixture(t),r=f.history[0].record;
 assert.equal(GENESIS,hash(JSON.stringify([DOMAIN,"GENESIS"])));
 assert.deepEqual(payload(r),Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",r.registryId,r.revision,r.previousDigest,r.checkpointDigest,r.previousRosterDigest,r.nextRosterDigest])));
});
test("changed live database denied despite signed rotation history",t=>{
 const f=fixture(t),context=Object.fromEntries(["registryDigest","checkpointDigest","historyHeadDigest"].map(k=>[k,hash(k)]));
 f.registry.issue(context,hash("recovery witness A"),hash("recovery witness B"));assert.throws(()=>f.check(),/DENY: reopening checkpoint anchor mismatch/);
});
test("history accessor rejected without invocation",t=>{
 const f=fixture(t),h=[...f.history];let reads=0;
 Object.defineProperty(h,"0",{enumerable:true,get(){reads++;return f.history[0];}});
 assert.throws(()=>f.check(h),/DENY: invalid rotation array position/);assert.equal(reads,0);
});

test("execution rotation signatures cannot authorize reopening rotation",t=>{
 const f=fixture(t),execution=require("../security/v280-parser-checkpoint-witness-rotation"),e=f.history[1];
 assert.notEqual(DOMAIN,execution.DOMAIN);assert.notEqual(GENESIS,execution.GENESIS);
 assert.notEqual(rosterDigest(pins(f.initial)),execution.rosterDigest(pins(f.initial)));
 const foreign=f.middle.map(w=>({witnessId:w.id,signature:crypto.sign(null,execution.payload(e.record),w.key.privateKey).toString("base64")}));
 assert.throws(()=>f.check([f.history[0],{...e,previousSignatures:foreign}]),/DENY: rotation signature mismatch/);
});
test("fully signed wrong final recovery checkpoint denied even with matching head",t=>{
 const f=fixture(t),e=f.transition(f.middle,f.final,2,hash(payload(f.history[0].record)),{checkpointDigest:hash("foreign recovery state")});
 assert.throws(()=>f.check([f.history[0],e],2,hash(payload(e.record))),/DENY: reopening checkpoint anchor mismatch/);
});

test("recovery rotation signatures cannot authorize reopening rotation",t=>{
 const f=fixture(t),recovery=require("../security/v280-parser-recovery-checkpoint-witness-rotation"),e=f.history[1];
 assert.notEqual(DOMAIN,recovery.DOMAIN);assert.notEqual(GENESIS,recovery.GENESIS);
 assert.notEqual(rosterDigest(pins(f.initial)),recovery.rosterDigest(pins(f.initial)));
 const foreign=f.final.map(w=>({witnessId:w.id,signature:crypto.sign(null,recovery.payload(e.record),w.key.privateKey).toString("base64")}));
 assert.throws(()=>f.check([f.history[0],{...e,nextSignatures:foreign}]),/DENY: rotation signature mismatch/);
});
test("rotation without key replacement does not retire active witnesses",t=>{
 const f=fixture(t),e=f.transition(f.initial,f.initial,1,GENESIS),v=f.check([e],1,hash(payload(e.record)));
 assert.equal(v.retiredKeysChecked,0);assert.equal(v.transitionSignaturesChecked,4);
 assert.equal(v.currentRosterDigest,f.initialPin);
});
test("retirement persists across an additional valid rotation generation",t=>{
 const f=fixture(t),third=f.transition(f.final,[f.d,f.e],3,f.head),head=hash(payload(third.record));
 const valid=f.check([...f.history,third],3,head);assert.equal(valid.retiredKeysChecked,3);
 const fourth=f.transition([f.d,f.e],[f.e,f.a],4,head);
 assert.throws(()=>f.check([...f.history,third,fourth],4,hash(payload(fourth.record))),/DENY: retired rotation key reintroduced/);
});
