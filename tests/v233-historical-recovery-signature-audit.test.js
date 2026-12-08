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

const hist=require("../security/v233-historical-recovery-signature-audit");
function verifyHistory(x,head,count,epochs,forbidden=[],pin=hist.rosterDigest("archive",epochs,forbidden)){return hist.auditHistoricalRecoverySignatures(x.proposalFile,"archive",head,count,epochs,forbidden,pin);}
test("historical signatures independently verified across reviewer rotation",t=>{const x=all(t),p=proposal(x),a=x.register(p),q=proposal(x),b=x.register(q,a.digest,1),epochs=[{startSequence:1,pins:p.pins},{startSequence:2,pins:q.pins}];const v=verifyHistory(x,b.digest,2,epochs);assert.equal(v.signaturesChecked,4);assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.historicalSourceSnapshotsReplayed,false);});
test("wrong historical keys denied",t=>{const x=all(t),p=proposal(x),a=x.register(p),q=proposal(x);assert.throws(()=>verifyHistory(x,a.digest,1,[{startSequence:1,pins:q.pins}]),/historical signature mismatch/);});
test("rotation cannot be applied retroactively",t=>{const x=all(t),p=proposal(x),a=x.register(p),q=proposal(x),b=x.register(q,a.digest,1);assert.throws(()=>verifyHistory(x,b.digest,2,[{startSequence:1,pins:p.pins}]),/historical signature mismatch/);});
test("retired key cannot reappear",t=>{const x=all(t),p=proposal(x),q=proposal(x);assert.throws(()=>hist.rosterDigest("archive",[{startSequence:1,pins:p.pins},{startSequence:2,pins:q.pins},{startSequence:3,pins:p.pins}],[]),/retired key/);});
test("duplicate key across identities denied",t=>{const x=all(t),p=proposal(x);assert.throws(()=>hist.rosterDigest("archive",[{startSequence:1,pins:[p.pins[0],{...p.pins[0],id:"other"}]}],[]),/reused/);});
test("forbidden key denied",t=>{const x=all(t),p=proposal(x),fp=createHash("sha256").update(p.keys[0].publicKey.export({type:"spki",format:"der"})).digest("hex");assert.throws(()=>hist.rosterDigest("archive",[{startSequence:1,pins:p.pins}],[fp]),/forbidden/);});
test("stale roster anchor denied",t=>{const x=all(t),p=proposal(x),a=x.register(p);assert.throws(()=>verifyHistory(x,a.digest,1,[{startSequence:1,pins:p.pins}],[],"0".repeat(64)),/roster anchor mismatch/);});
test("roster must start at sequence one",t=>{const x=all(t),p=proposal(x);assert.throws(()=>hist.rosterDigest("archive",[{startSequence:2,pins:p.pins}],[]),/roster sequence/);});
test("duplicate epoch boundary denied",t=>{const x=all(t),p=proposal(x);assert.throws(()=>hist.rosterDigest("archive",[{startSequence:1,pins:p.pins},{startSequence:1,pins:p.pins}],[]),/roster sequence/);});
test("roster pin order does not change anchor",t=>{const x=all(t),p=proposal(x);assert.equal(hist.rosterDigest("archive",[{startSequence:1,pins:p.pins}],[]),hist.rosterDigest("archive",[{startSequence:1,pins:[...p.pins].reverse()}],[]));});
test("tampered stored signature denied independently",t=>{const x=all(t),p=proposal(x),a=x.register(p),d=new DatabaseSync(x.proposalFile);try{const e=JSON.parse(d.prepare("SELECT evidence FROM v232_proposals").get().evidence);e[1][0][1]=Buffer.alloc(64).toString("base64");d.prepare("UPDATE v232_proposals SET evidence=?").run(JSON.stringify(e));}finally{d.close();}assert.throws(()=>verifyHistory(x,a.digest,1,[{startSequence:1,pins:p.pins}]),/historical signature mismatch/);});
test("stale proposal tip denied",t=>{const x=all(t),p=proposal(x);x.register(p);assert.throws(()=>verifyHistory(x,x.proposalGenesis,0,[{startSequence:1,pins:p.pins}]),/proposal head mismatch/);});
test("missing archive never created",t=>{const x=all(t),p=proposal(x),epochs=[{startSequence:1,pins:p.pins}],missing=path.join(x.dir,"missing.sqlite");assert.throws(()=>hist.auditHistoricalRecoverySignatures(missing,"archive",x.proposalGenesis,0,epochs,[],hist.rosterDigest("archive",epochs,[])));assert.equal(fs.existsSync(missing),false);});
