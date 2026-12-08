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

test("successful verification has durable VERIFIED outcome and cannot be recorded as rejection",t=>{const x=both(t),s=x.f.open();s.complete(x.f.responses(s));assert.equal(x.registry.outcome(s.challenge),"VERIFIED");assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/rejection not established/);});
test("failed verification persists REJECTED outcome",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));assert.equal(x.registry.outcome(s.challenge),"REJECTED");assert.equal(record(x.registry,x.db,s.challenge,x.g,0).sequence,1);});
test("outcome survives reopen",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const other=new Registry(x.file);try{assert.equal(other.outcome(s.challenge),"REJECTED");}finally{other.close();}});
test("interrupted pending outcome cannot become rejection",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const d=new DatabaseSync(x.file);try{d.exec("UPDATE v229_outcomes SET outcome='PENDING'");}finally{d.close();}assert.equal(x.registry.outcome(s.challenge),"PENDING");assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/rejection not established/);});
test("missing outcome fails closed",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const d=new DatabaseSync(x.file);try{d.exec("DELETE FROM v229_outcomes");}finally{d.close();}assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/outcome missing/);});
test("altered outcome binding fails closed",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const d=new DatabaseSync(x.file);try{d.exec("UPDATE v229_outcomes SET binding='bad'");}finally{d.close();}assert.throws(()=>record(x.registry,x.db,s.challenge,x.g,0),/outcome missing or altered/);});
test("duplicate completion cannot overwrite VERIFIED outcome",t=>{const x=both(t),s=x.f.open();s.complete(x.f.responses(s));assert.throws(()=>s.complete([]),/consumed/);assert.equal(x.registry.outcome(s.challenge),"VERIFIED");});
test("outcome insertion failure rolls back consumption",t=>{const x=both(t),s=x.f.open(),d=new DatabaseSync(x.file);try{d.prepare("INSERT INTO v229_outcomes VALUES(?,?,'PENDING')").run(s.challenge.nonce,"bad");}finally{d.close();}assert.throws(()=>s.complete([]));assert.equal(x.registry.status(s.challenge.nonce),"ISSUED");});
