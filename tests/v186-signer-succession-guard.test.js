"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {snapshotDigest}=require("../security/v181-dual-root-continuity");
const {TransactionalReplayLedger}=require("../security/v183-transactional-replay-ledger");
const {historyPayload}=require("../security/v185-signed-history-verifier");
const {DOMAIN,fingerprint,transitionPayload,stateDigest,verifySuccession,verifyCurrentSignerHistory}=
  require("../security/v186-signer-succession-guard");
const A="a".repeat(64),B="b".repeat(64),Z="0".repeat(64);
function keys(){const pair=generateKeyPairSync("ed25519");return {...pair,pem:pair.publicKey.export({format:"pem",type:"spki"}).toString()};}
function setup(){
  const founder=keys(),successor=keys(),intruder=keys();
  const root={initialId:"founder",initialFingerprint:fingerprint(founder.pem)};
  const register={domain:DOMAIN,initialId:"founder",initialPublicKeyPem:founder.pem,transitions:[]};
  const initialDigest=stateDigest("founder",root.initialFingerprint,[]);
  function rotate(from,fromName,to,toName,previousDigest,epoch){
    const payload=transitionPayload(epoch,fromName,toName,previousDigest,fingerprint(to.pem));
    return {epoch,from:fromName,to:toName,toPublicKeyPem:to.pem,previousDigest,
      oldSignature:sign(null,payload,from.privateKey).toString("base64"),
      newSignature:sign(null,payload,to.privateKey).toString("base64")};
  }
  function finalDigest(events){
    const hashed=events.map(t=>{
      const payload=transitionPayload(t.epoch,t.from,t.to,t.previousDigest,fingerprint(t.toPublicKeyPem));
      const {createHash}=require("node:crypto");
      return createHash("sha256").update(payload).update(Buffer.from(t.oldSignature,"base64"))
        .update(Buffer.from(t.newSignature,"base64")).digest("hex");
    });
    return stateDigest("founder",root.initialFingerprint,hashed);
  }
  const first=rotate(founder,"founder",successor,"successor",initialDigest,1);
  return {founder,successor,intruder,root,register,initialDigest,rotate,finalDigest,first};
}
test("v186 validates independently anchored founder register",()=>{const f=setup();
  assert.equal(verifySuccession(f.register,f.root,f.initialDigest).activeId,"founder");
});
test("v186 accepts dual signed rotation",()=>{const f=setup();f.register.transitions.push(f.first);
  assert.equal(verifySuccession(f.register,f.root,f.finalDigest(f.register.transitions)).activeId,"successor");
});
test("v186 rejects omitted transition against final anchor",()=>{const f=setup();
  assert.throws(()=>verifySuccession(f.register,f.root,f.finalDigest([f.first])),/end anchor/);
});
test("v186 rejects wrong founder key",()=>{const f=setup();f.register.initialPublicKeyPem=f.intruder.pem;
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/founder key mismatch/);
});
test("v186 rejects wrong founder identity",()=>{const f=setup();f.register.initialId="other";
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/founder identity/);
});
test("v186 rejects forged old signer signature",()=>{const f=setup();
  f.first.oldSignature=sign(null,transitionPayload(1,"founder","successor",f.initialDigest,fingerprint(f.successor.pem)),f.intruder.privateKey).toString("base64");
  f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.finalDigest([f.first])),/dual governance/);
});
test("v186 rejects forged successor signature",()=>{const f=setup();
  f.first.newSignature=sign(null,transitionPayload(1,"founder","successor",f.initialDigest,fingerprint(f.successor.pem)),f.intruder.privateKey).toString("base64");
  f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.finalDigest([f.first])),/dual governance/);
});
test("v186 rejects wrong previous register anchor",()=>{const f=setup();
  f.first.previousDigest=A;f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/rollback or fork/);
});
test("v186 rejects repeated signer ID",()=>{const f=setup();
  f.register.transitions.push(f.first);
  const p=f.finalDigest([f.first]);
  f.register.transitions.push(f.rotate(f.successor,"successor",f.intruder,"founder",p,2));
  assert.throws(()=>verifySuccession(f.register,f.root,p),/succession or replay/);
});
test("v186 rejects reintroduced revoked key",()=>{const f=setup();
  f.register.transitions.push(f.first);
  const p=f.finalDigest([f.first]);
  f.register.transitions.push(f.rotate(f.successor,"successor",f.founder,"founder-new-id",p,2));
  assert.throws(()=>verifySuccession(f.register,f.root,p),/revoked signer key/);
});
test("v186 rejects epoch gaps",()=>{const f=setup();f.first.epoch=2;f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/succession or replay/);
});
test("v186 rejects unrecognized extension fields",()=>{const f=setup();f.register.granted=true;
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/schema/);
});
test("v186 rejects mutable accessor transition",()=>{const f=setup();let calls=0;
  Object.defineProperty(f.first,"to",{enumerable:true,get(){calls++;return "successor";}});
  f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/accessor/);
  assert.equal(calls,0);
});
test("v186 rejects wrong terminal digest",()=>{const f=setup();f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,Z),/end anchor/);
});
test("v186 rejects malformed successor key",()=>{const f=setup();f.first.toPublicKeyPem="bad";
  f.register.transitions.push(f.first);
  assert.throws(()=>verifySuccession(f.register,f.root,f.initialDigest),/public key PEM/);
});
test("v186 verifies current successor signature against persisted historical roots",t=>{
  const f=setup(),dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v186-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const filename=path.join(dir,"state.db");
  const db=new TransactionalReplayLedger(filename);
  t.after(()=>{try{db.close();}catch{}});
  const v={sequence:3,stateRoot:A,evidenceRoot:B,previousDigest:Z};
  const initial={...v,digest:snapshotDigest(v)};
  db.bootstrap(initial,initial.digest);
  f.register.transitions.push(f.first);
  const envelope={domain:"PALACO-INDUSTRIE/v185/signed-history/1",snapshots:[initial],
    signature:sign(null,historyPayload([initial]),f.successor.privateKey).toString("base64")};
  const result=verifyCurrentSignerHistory(filename,envelope,f.register,f.root,f.finalDigest([f.first]));
  assert.equal(result.verdict,"CURRENT_SIGNER_HISTORY_MATCH_ONLY");
  assert.equal(result.signerId,"successor");
  assert.equal(result.historicalRootsChecked,1);
});
test("v186 revoked founder cannot sign current successor history",t=>{
  const f=setup(),dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v186-"));
  t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
  const file=path.join(dir,"state.db"),db=new TransactionalReplayLedger(file);
  t.after(()=>{try{db.close();}catch{}});
  const data={sequence:3,stateRoot:A,evidenceRoot:B,previousDigest:Z};
  const initial={...data,digest:snapshotDigest(data)};
  db.bootstrap(initial,initial.digest);
  f.register.transitions.push(f.first);
  const envelope={domain:"PALACO-INDUSTRIE/v185/signed-history/1",snapshots:[initial],
    signature:sign(null,historyPayload([initial]),f.founder.privateKey).toString("base64")};
  assert.throws(()=>verifyCurrentSignerHistory(file,envelope,f.register,f.root,f.finalDigest([f.first])),/signature mismatch/);
});
