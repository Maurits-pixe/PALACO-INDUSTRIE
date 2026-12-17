"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const crypto=require("node:crypto");
const fs=require("node:fs");
const os=require("node:os");
const path=require("node:path");
const {open}=require("../security/v280-parser-recovery-ledger-reopening-challenge-registry");
const {inspect}=require("../security/v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const {DOMAIN,GENESIS,payload,rosterDigest,audit}=require("../security/v280-parser-recovery-ledger-reopening-checkpoint-succession");
const hash=x=>crypto.createHash("sha256").update(x).digest("hex");
function fixture(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v280-reopening-succession-")),file=path.join(dir,"registry.sqlite"),registry=open(file);
 t.after(()=>{registry.close();fs.rmSync(dir,{recursive:true,force:true});});
 const keys=[crypto.generateKeyPairSync("ed25519"),crypto.generateKeyPairSync("ed25519")];
 const pins=keys.map((k,i)=>({id:"witness-"+i,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"})}));
 const rosterPin=rosterDigest(pins),registryId=hash("test registry");
 const context=Object.fromEntries(["registryDigest","checkpointDigest","historyHeadDigest"].map(k=>[k,hash(k)]));
 const issue=()=>registry.issue(context,hash("test recovery witness A"),hash("test recovery witness B"),300000);
 const sign=record=>({record,signatures:keys.map((k,i)=>({witnessId:pins[i].id,signature:crypto.sign(null,payload(record),k.privateKey).toString("base64")}))});
 const make=(revision,previousDigest,checkpointDigest)=>sign({registryId,revision,previousDigest,checkpointDigest,witnessRosterDigest:rosterPin});
 const first=make(1,GENESIS,inspect(file).checkpointDigest);
 issue();const second=make(2,hash(payload(first.record)),inspect(file).checkpointDigest);
 const history=[first,second],head=hash(payload(second.record));
 const check=(h=history,rev=2,end=head,p=pins,rp=rosterPin,db=file,id=registryId)=>audit(db,id,p,rp,h,rev,end);
 return {file,dir,registry,keys,pins,rosterPin,registryId,issue,sign,make,history,head,check};
}
test("two generation dual witness history matches exact local state and external anchors",t=>{
 const f=fixture(t),v=f.check();
 assert.equal(v.verdict,"ANCHORED_SIGNED_REOPENING_CHECKPOINT_HISTORY_ONLY");assert.equal(v.revision,2);assert.equal(v.headDigest,f.head);assert.equal(v.registryId,f.registryId);
 assert.equal(v.checkpointSignaturesChecked,4);assert.equal(v.exactHistoricalHeadMatch,true);assert.equal(v.exactCheckpointMatch,true);
 for(const k of ["externalAnchorIndependentlyAuthenticated","databaseRollbackProtectionVerified","historicalStateTransitionsIndependentlyVerified","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");assert.ok(Object.isFrozen(v));
});
test("genesis and payload independently match domain-separated canonical encoding",t=>{
 const f=fixture(t),r=f.history[0].record;
 assert.equal(GENESIS,hash(JSON.stringify([DOMAIN,"GENESIS"])));
 assert.deepEqual(payload(r),Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",r.registryId,r.revision,r.previousDigest,r.checkpointDigest,r.witnessRosterDigest])));
 assert.deepEqual(payload(Object.fromEntries(Object.entries(r).reverse())),payload(r));
});
test("older signed history denied by externally retained revision",t=>{
 const f=fixture(t);assert.throws(()=>f.check(f.history.slice(0,1)),/DENY: succession revision anchor mismatch/);
});
test("valid alternate signed history at same revision denied by retained head",t=>{
 const f=fixture(t),first=f.make(1,GENESIS,hash("alternate historical state")),second=f.make(2,hash(payload(first.record)),f.history[1].record.checkpointDigest);
 assert.throws(()=>f.check([first,second]),/DENY: succession head anchor mismatch/);
});
for(const [field,value] of [["registryId",hash("other registry")],["revision",3],["previousDigest",hash("other predecessor")],["witnessRosterDigest",hash("other roster")]]){
 test("resigned wrong "+field+" rejected",t=>{
  const f=fixture(t),second=f.sign({...f.history[1].record,[field]:value});
  assert.throws(()=>f.check([f.history[0],second],2,hash(payload(second.record))),/DENY: checkpoint succession binding mismatch/);
 });
}
test("reordered history rejected",t=>{
 const f=fixture(t);assert.throws(()=>f.check([...f.history].reverse()),/DENY: checkpoint succession binding mismatch/);
});
test("duplicate witness identity rejected",t=>{
 const f=fixture(t),p=[f.pins[0],{...f.pins[1],id:f.pins[0].id}];
 assert.throws(()=>f.check(f.history,2,f.head,p),/DENY: invalid succession witness/);
});
test("duplicate witness key rejected even with different identities",t=>{
 const f=fixture(t),p=[f.pins[0],{...f.pins[1],publicKeyPem:f.pins[0].publicKeyPem}];
 assert.throws(()=>f.check(f.history,2,f.head,p),/DENY: duplicate succession witness key/);
});
test("different valid roster rejected by external roster anchor",t=>{
 const f=fixture(t),other=crypto.generateKeyPairSync("ed25519"),p=[f.pins[0],{...f.pins[1],publicKeyPem:other.publicKey.export({type:"spki",format:"pem"})}];
 assert.throws(()=>f.check(f.history,2,f.head,p),/DENY: succession roster anchor mismatch/);
});
test("duplicate signature witness rejected",t=>{
 const f=fixture(t),e=f.history[1],second={...e,signatures:[e.signatures[0],e.signatures[0]]};
 assert.throws(()=>f.check([f.history[0],second]),/DENY: invalid succession signature/);
});
test("tampered signature rejected",t=>{
 const f=fixture(t),e=f.history[1],sig=Buffer.from(e.signatures[0].signature,"base64");sig[0]^=1;
 const second={...e,signatures:[{...e.signatures[0],signature:sig.toString("base64")},e.signatures[1]]};
 assert.throws(()=>f.check([f.history[0],second]),/DENY: succession signature mismatch/);
});
test("witness and signature ordering does not alter historical head",t=>{
 const f=fixture(t),baseline=f.check(),h=f.history.map(e=>({...e,signatures:[...e.signatures].reverse()}));
 assert.deepEqual(f.check(h,2,f.head,[...f.pins].reverse()),baseline);
});
test("valid signed history rejects changed local registry",t=>{
 const f=fixture(t);f.issue();assert.throws(()=>f.check(),/DENY: reopening checkpoint anchor mismatch/);
});
test("valid historical database rejected against current signed history",t=>{
 const f=fixture(t),old=path.join(f.dir,"old.sqlite"),h=open(old);h.close();
 assert.equal(inspect(old).checkpointDigest,f.history[0].record.checkpointDigest);
 assert.throws(()=>f.check(f.history,2,f.head,f.pins,f.rosterPin,old),/DENY: reopening checkpoint anchor mismatch/);
});
test("history accessor position rejected without getter execution",t=>{
 const f=fixture(t),h=[...f.history];let reads=0;Object.defineProperty(h,"0",{enumerable:true,get(){reads++;return f.history[0];}});
 assert.throws(()=>f.check(h),/DENY: invalid succession array position/);assert.equal(reads,0);
});
test("signed revision getter rejected without invocation",t=>{
 const f=fixture(t),r={...f.history[1].record};let reads=0;Object.defineProperty(r,"revision",{enumerable:true,get(){reads++;return 2;}});
 assert.throws(()=>f.check([f.history[0],{...f.history[1],record:r}]),/DENY: invalid succession record/);assert.equal(reads,0);
});
test("history budget rejects oversized array before database access",t=>{
 const f=fixture(t);assert.throws(()=>f.check(new Array(4097)),/DENY: invalid succession array budget/);
});

test("execution and reopening history domains are cryptographically distinct",t=>{
 const f=fixture(t),execution=require("../security/v280-parser-execution-checkpoint-succession");
 assert.notEqual(DOMAIN,execution.DOMAIN);assert.notEqual(GENESIS,execution.GENESIS);
 assert.notEqual(rosterDigest(f.pins),execution.rosterDigest(f.pins));
 assert.notDeepEqual(payload(f.history[0].record),execution.payload(f.history[0].record));
 const e=f.history[1],second={...e,signatures:f.keys.map((k,i)=>({witnessId:f.pins[i].id,signature:crypto.sign(null,execution.payload(e.record),k.privateKey).toString("base64")}))};
 assert.throws(()=>f.check([f.history[0],second]),/DENY: succession signature mismatch/);
});
test("signed history with valid signatures but wrong final state denied",t=>{
 const f=fixture(t),second=f.make(2,hash(payload(f.history[0].record)),hash("wrong recovery state"));
 assert.throws(()=>f.check([f.history[0],second],2,hash(payload(second.record))),/DENY: reopening checkpoint anchor mismatch/);
});

test("recovery history signatures cannot be replayed as reopening history",t=>{
 const f=fixture(t),recovery=require("../security/v280-parser-recovery-checkpoint-succession");
 assert.notEqual(DOMAIN,recovery.DOMAIN);assert.notEqual(GENESIS,recovery.GENESIS);
 assert.notEqual(rosterDigest(f.pins),recovery.rosterDigest(f.pins));
 const e=f.history[1],second={...e,signatures:f.keys.map((k,i)=>({witnessId:f.pins[i].id,signature:crypto.sign(null,recovery.payload(e.record),k.privateKey).toString("base64")}))};
 assert.throws(()=>f.check([f.history[0],second]),/DENY: succession signature mismatch/);
});
test("missing intermediate revision denied even with newly signed later checkpoint",t=>{
 const f=fixture(t),third=f.make(3,hash(payload(f.history[1].record)),inspect(f.file).checkpointDigest);
 assert.throws(()=>f.check([f.history[0],third],2,hash(payload(third.record))),/DENY: checkpoint succession binding mismatch/);
});
