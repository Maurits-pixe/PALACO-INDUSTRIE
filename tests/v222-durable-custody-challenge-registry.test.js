"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {generateKeyPairSync,sign,createHash}=require("node:crypto");
const a=require("../security/v217-durable-split-view-incident-register");
const c=require("../security/v218-independent-incident-checkpoint-attestation");
const m=require("../security/v220-independent-external-incident-custody");
const v=require("../security/v221-independent-custody-challenge-response");
function fixture(registry){
 const id="archive",head=a.genesis(id);
 const keys=ids=>ids.map(id=>({id,...generateKeyPairSync("ed25519")}));
 const w=keys(["w1","w2"]),k=keys(["c1","c2"]);
 const pins=ks=>ks.map(x=>({id:x.id,publicKeyPem:x.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const wp=pins(w),kp=pins(k);
 const record={domain:c.DOMAIN,archiveId:id,sequence:1,incidentCount:0,incidentHead:head,previousCheckpoint:c.checkpointGenesis(id)};
 const cp={record,signatures:w.map(x=>({witnessId:x.id,signature:sign(null,c.checkpointPayload(record),x.privateKey).toString("base64")}))};
 const tip=c.checkpointDigest(cp);
 const rr={domain:m.DOMAIN,archiveId:id,sequence:1,checkpointDigest:tip,incidentHead:head,incidentCount:0,previousReceipt:m.receiptGenesis(id)};
 const receipt={record:rr,signatures:k.map(x=>({custodianId:x.id,signature:sign(null,m.receiptPayload(rr),x.privateKey).toString("base64")}))};
 const artifact=Buffer.from("synthetic archive artifact"),sha=createHash("sha256").update(artifact).digest("hex");
 const open=(ttl=30000,d=sha,n=artifact.length)=>registry.issue(id,[cp],wp,tip,head,0,[receipt],kp,m.receiptDigest(receipt),[],d,n,ttl);
 const responses=s=>k.map(x=>({custodianId:x.id,signature:sign(null,v.responsePayload(s.challenge,x.id),x.privateKey).toString("base64"),artifact:Buffer.from(artifact)}));
 return {open,responses,artifact,sha};
}

const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const {DurableCustodyChallengeRegistry:Registry}=require("../security/v222-durable-custody-challenge-registry");
function setup(t){
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v222-")));
 const file=path.join(dir,"registry.sqlite"),registry=new Registry(file);
 t.after(()=>{try{registry.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
 return {dir,file,registry,f:fixture(registry)};
}
test("successful verification persists consumption",t=>{const {registry,f}=setup(t),s=f.open();assert.equal(registry.status(s.challenge.nonce),"ISSUED");const r=s.complete(f.responses(s));assert.equal(r.durableConsumptionRecorded,true);assert.equal(r.releaseAllowed,false);assert.equal(registry.status(s.challenge.nonce),"CONSUMED");});
test("failed verification burns durable nonce",t=>{const {registry,f}=setup(t),s=f.open();assert.throws(()=>s.complete([]),/two custody/);assert.equal(registry.status(s.challenge.nonce),"CONSUMED");assert.throws(()=>s.complete(f.responses(s)),/consumed/);});
test("consumption survives reopen",t=>{const {registry,file,f}=setup(t),s=f.open();s.complete(f.responses(s));registry.close();const other=new Registry(file);try{assert.equal(other.status(s.challenge.nonce),"CONSUMED");}finally{other.close();}});
test("separate connection observes durable transition",t=>{const {file,f}=setup(t),s=f.open(),other=new Registry(file);try{assert.equal(other.status(s.challenge.nonce),"ISSUED");s.complete(f.responses(s));assert.equal(other.status(s.challenge.nonce),"CONSUMED");}finally{other.close();}});
test("expired challenge burns nonce",async t=>{const {registry,f}=setup(t),s=f.open(1),responses=f.responses(s);await new Promise(r=>setTimeout(r,20));assert.throws(()=>s.complete(responses),/expired/);assert.equal(registry.status(s.challenge.nonce),"CONSUMED");});
test("altered registry binding denies completion",t=>{const {file,f}=setup(t),s=f.open(),db=new DatabaseSync(file);try{db.prepare("UPDATE v222_challenges SET binding=? WHERE nonce=?").run("bad",s.challenge.nonce);}finally{db.close();}assert.throws(()=>s.complete(f.responses(s)),/altered/);});
test("missing registry row denies completion",t=>{const {file,f}=setup(t),s=f.open(),db=new DatabaseSync(file);try{db.prepare("DELETE FROM v222_challenges WHERE nonce=?").run(s.challenge.nonce);}finally{db.close();}assert.throws(()=>s.complete(f.responses(s)),/missing/);});
test("invalid nonce rejected",t=>{const {registry}=setup(t);assert.throws(()=>registry.status("bad"),/invalid nonce/);});
test("unknown nonce returns null",t=>{const {registry}=setup(t);assert.equal(registry.status("0".repeat(64)),null);});
test("symbolic link registry denied",t=>{const {dir,file}=setup(t),link=path.join(dir,"link.sqlite");fs.symlinkSync(file,link);assert.throws(()=>new Registry(link),/unsafe registry file/);});
