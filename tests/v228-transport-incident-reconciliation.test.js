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

const inc=require("../security/v227-durable-network-incident-registry");
const {recordRejectedTransport:record}=require("../security/v228-transport-incident-reconciliation");
function both(t){
 const s=setup(t),file=path.join(s.dir,"incidents.sqlite"),db=new inc.NetworkIncidentRegistry(file,"archive"),g=inc.genesis("archive");
 db.bootstrap(g);t.after(()=>db.close());
 return {...s,incidentFile:file,db,g};
}
test("consumed challenge reconciles with anchored incident chain",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]),/two custody/);const v=record(x.registry,x.db,s.challenge,x.g,0);assert.equal(v.releaseAllowed,false);assert.equal(inc.auditNetworkIncidents(x.incidentFile,"archive",v.digest,1).incidentsChecked,1);});
test("issued challenge cannot be recorded",t=>{const x=both(t),s=x.f.open();assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/not reconciled/);});
test("changed challenge binding rejected",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));assert.throws(()=>record(x.registry,x.db,{...s.challenge,artifactDigest:"f".repeat(64)},x.g,0),/not reconciled/);});
test("duplicate incident rejected",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const v=record(x.registry,x.db,s.challenge,x.g,0);assert.throws(()=>record(x.registry,x.db,s.challenge,v.digest,1),/duplicate/);});
test("stale incident anchor rejected",t=>{const x=both(t),s=x.f.open(),z=x.f.open();assert.throws(()=>s.complete([]));assert.throws(()=>z.complete([]));record(x.registry,x.db,s.challenge,x.g,0);assert.throws(()=>record(x.registry,x.db,z.challenge,x.g,0),/head mismatch/);});
test("deleted challenge cannot be reconciled",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const db=new DatabaseSync(x.file);try{db.prepare("DELETE FROM v222_challenges WHERE nonce=?").run(s.challenge.nonce);}finally{db.close();}assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/not reconciled/);});
test("wrong registry type denied",()=>assert.throws(()=>record({}, {}, {}, "",0),/invalid incident registries/));
