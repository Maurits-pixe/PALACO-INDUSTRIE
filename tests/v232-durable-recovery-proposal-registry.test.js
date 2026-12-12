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

const recovery=require("../security/v231-independent-signed-recovery-plan");
function proposal(x,kind="rejected"){
 const s=x.f.open();
 if(kind==="rejected")assert.throws(()=>s.complete([]));
 if(kind==="verified")s.complete(x.f.responses(s));
 const d=new DatabaseSync(x.file,{readOnly:true});let binding;
 try{binding=d.prepare("SELECT binding FROM v222_challenges WHERE nonce=?").get(s.challenge.nonce).binding;}finally{d.close();}
 const record={domain:recovery.DOMAIN,archiveId:"archive",challengeDigest:anchor(x),incidentHead:x.g,incidentCount:0,nonce:s.challenge.nonce,binding,action:"PROPOSE_REJECTED_INCIDENT_RECONCILIATION"};
 const keys=["reviewer1","reviewer2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 function make(r=record){return {record:r,signatures:keys.map(k=>({reviewerId:k.id,signature:sign(null,recovery.recoveryPayload(r),k.privateKey).toString("base64")}))};}
 function verify(p=make(),ps=pins,forbidden=[],head=x.g,count=0,snapshot=anchor(x)){return recovery.verifyRecoveryPlan(x.file,x.incidentFile,"archive",head,count,snapshot,p,ps,forbidden);}
 return {s,record,keys,pins,make,verify};
}

const reg=require("../security/v232-durable-recovery-proposal-registry");
function all(t){
 const x=both(t),file=path.join(x.dir,"proposals.sqlite"),db=new reg.RecoveryProposalRegistry(file,"archive"),g=reg.genesis("archive");
 db.bootstrap(g);t.after(()=>db.close());
 function register(p,head=g,count=0,plan=p.make(),pins=p.pins){return db.register(x.file,x.incidentFile,x.g,0,anchor(x),plan,pins,[],head,count);}
 return {...x,proposalFile:file,proposalDb:db,proposalGenesis:g,register};
}
test("verified proposal persists without execution",t=>{const x=all(t),p=proposal(x),v=x.register(p);assert.equal(v.sequence,1);assert.equal(v.executionAllowed,false);assert.equal(v.authorization,"DENY");const a=reg.auditRecoveryProposals(x.proposalFile,"archive",v.digest,1);assert.equal(a.proposalsChecked,1);assert.equal(a.historicalSignaturesReverified,false);});
test("duplicate proposal denied even with reversed signature order",t=>{const x=all(t),p=proposal(x),v=x.register(p),plan=p.make();plan.signatures.reverse();assert.throws(()=>x.register(p,v.digest,1,plan),/duplicate proposal/);});
test("stale writer anchor denied",t=>{const x=all(t),p=proposal(x);x.register(p);assert.throws(()=>x.register(p),/head mismatch/);});
test("forged signature never registered",t=>{const x=all(t),p=proposal(x),plan=p.make();plan.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.register(p,undefined,undefined,plan),/signature mismatch/);assert.equal(reg.auditRecoveryProposals(x.proposalFile,"archive",x.proposalGenesis,0).proposalsChecked,0);});
test("verified challenge cannot be registered",t=>{const x=all(t),p=proposal(x,"verified");assert.throws(()=>x.register(p),/eligible rejected/);});
test("two distinct proposals replay against terminal anchor",t=>{const x=all(t),p=proposal(x),v=x.register(p),q=proposal(x),z=x.register(q,v.digest,1);assert.equal(reg.auditRecoveryProposals(x.proposalFile,"archive",z.digest,2).proposalsChecked,2);});
test("tampered evidence denied",t=>{const x=all(t),p=proposal(x),v=x.register(p),d=new DatabaseSync(x.proposalFile);try{d.exec("UPDATE v232_proposals SET evidence='[]'");}finally{d.close();}assert.throws(()=>reg.auditRecoveryProposals(x.proposalFile,"archive",v.digest,1),/invalid proposal evidence/);});
test("deleted proposal denied",t=>{const x=all(t),p=proposal(x),v=x.register(p),d=new DatabaseSync(x.proposalFile);try{d.exec("DELETE FROM v232_proposals");}finally{d.close();}assert.throws(()=>reg.auditRecoveryProposals(x.proposalFile,"archive",v.digest,1),/history incomplete/);});
test("rollback to old anchor denied",t=>{const x=all(t),p=proposal(x);x.register(p);assert.throws(()=>reg.auditRecoveryProposals(x.proposalFile,"archive",x.proposalGenesis,0),/head mismatch/);});
test("missing audit file never created",t=>{const x=all(t),missing=path.join(x.dir,"missing.sqlite");assert.throws(()=>reg.auditRecoveryProposals(missing,"archive",x.proposalGenesis,0));assert.equal(fs.existsSync(missing),false);});
test("reinitialization denied",t=>{const x=all(t);assert.throws(()=>x.proposalDb.bootstrap(x.proposalGenesis),/already initialized/);});
test("wrong archive identity denied",t=>{const x=all(t);assert.throws(()=>reg.auditRecoveryProposals(x.proposalFile,"other",x.proposalGenesis,0),/head mismatch/);});
