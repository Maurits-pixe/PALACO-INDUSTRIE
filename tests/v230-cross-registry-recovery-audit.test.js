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

const audit=require("../security/v230-cross-registry-recovery-audit");
function anchor(x){
 const d=new DatabaseSync(x.file,{readOnly:true});try{
 const c=d.prepare("SELECT nonce,binding,state FROM v222_challenges ORDER BY nonce").all().map(r=>[r.nonce,r.binding,r.state]);
 const o=d.prepare("SELECT nonce,binding,outcome FROM v229_outcomes ORDER BY nonce").all().map(r=>[r.nonce,r.binding,r.outcome]);
 return createHash("sha256").update(JSON.stringify([audit.DOMAIN,"CHALLENGE_SNAPSHOT","archive",c,o])).digest("hex");
 }finally{d.close();}
}
function run(x,head=x.g,count=0,pin=anchor(x)){return audit.auditCrossRegistry(x.file,x.incidentFile,"archive",head,count,pin);}
function mutate(x,sql){const d=new DatabaseSync(x.file);try{d.exec(sql);}finally{d.close();}}
test("empty snapshots reconcile",t=>{const x=both(t),v=run(x);assert.equal(v.verdict,"CROSS_REGISTRY_SNAPSHOT_CONSISTENT_ONLY");assert.equal(v.releaseAllowed,false);});
test("issued challenge remains unresolved",t=>{const x=both(t),s=x.f.open();assert.equal(run(x).unresolved[0].reason,"ISSUED_UNRESOLVED");});
test("verified challenge reconciles without incident",t=>{const x=both(t),s=x.f.open();s.complete(x.f.responses(s));assert.equal(run(x).unresolved.length,0);});
test("rejected challenge without incident flagged",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));assert.equal(run(x).unresolved[0].reason,"REJECTED_WITHOUT_INCIDENT");});
test("rejected challenge with matching incident reconciles",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));const v=record(x.registry,x.db,s.challenge,x.g,0);assert.equal(run(x,v.digest,1).unresolved.length,0);});
test("pending outcome remains unresolved",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));mutate(x,"UPDATE v229_outcomes SET outcome='PENDING'");assert.equal(run(x).unresolved[0].reason,"PENDING_OUTCOME");});
test("legacy consumed challenge without outcome flagged",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));mutate(x,"DELETE FROM v229_outcomes");assert.equal(run(x).unresolved[0].reason,"MISSING_OUTCOME");});
test("stale external challenge snapshot denied",t=>{const x=both(t),pin=anchor(x);x.f.open();assert.throws(()=>run(x,x.g,0,pin),/snapshot mismatch/);});
test("orphaned outcome denied even with matching snapshot pin",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));mutate(x,"DELETE FROM v222_challenges");assert.throws(()=>run(x),/orphaned/);});
test("incident attached to verified outcome denied",t=>{const x=both(t),s=x.f.open();s.complete(x.f.responses(s));const v=x.db.append(s.challenge.nonce,x.registry.assertConsumed(s.challenge),"TRANSPORT_REJECTED",x.g,0);assert.throws(()=>run(x,v.digest,1),/matching rejection/);});
test("stale external incident head denied",t=>{const x=both(t),s=x.f.open();assert.throws(()=>s.complete([]));record(x.registry,x.db,s.challenge,x.g,0);assert.throws(()=>run(x),/incident head mismatch/);});
test("missing archive never created",t=>{const x=both(t),missing=path.join(x.dir,"missing.sqlite");assert.throws(()=>audit.auditCrossRegistry(missing,x.incidentFile,"archive",x.g,0,anchor(x)));assert.equal(fs.existsSync(missing),false);});
