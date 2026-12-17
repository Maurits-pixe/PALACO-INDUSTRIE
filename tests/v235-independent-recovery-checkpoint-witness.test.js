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

const succession=require("../security/v234-signed-reviewer-succession");
function chain(x){
 const p=proposal(x),a=x.register(p),q=proposal(x),b=x.register(q,a.digest,1);
 const epochs=[{startSequence:1,pins:p.pins},{startSequence:2,pins:q.pins}],initial=hist.rosterDigest("archive",epochs.slice(0,1),[]),roster=hist.rosterDigest("archive",epochs,[]);
 const sigs=(keys,payload)=>keys.map(k=>({reviewerId:k.id,signature:sign(null,payload,k.privateKey).toString("base64")}));
 const record={archiveId:"archive",startSequence:2,oldRosterDigest:initial,newRosterDigest:roster,previousTransition:succession.genesis("archive",initial)};
 const payload=succession.transitionPayload(record),transition={record,oldSignatures:sigs(p.keys,payload),newSignatures:sigs(q.keys,payload)},tip=succession.transitionDigest(transition);
 const cr={archiveId:"archive",proposalCount:2,proposalHead:b.digest,rosterDigest:roster,transitionHead:tip},checkpoint={record:cr,signatures:sigs(q.keys,succession.checkpointPayload(cr))};
 function verify(ts=[transition],end=tip,cp=checkpoint,ep=epochs,ip=initial,rp=roster){return succession.auditSignedCheckpoint(x.proposalFile,"archive",b.digest,2,ep,[],ts,ip,end,rp,cp);}
 return {p,q,a,b,epochs,initial,roster,transition,tip,checkpoint,verify,sigs};
}

const witness=require("../security/v235-independent-recovery-checkpoint-witness");
function witnessed(x){
 const c=chain(x),keys=["witness1","witness2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const pin=witness.witnessRosterDigest("archive",pins,c.epochs,[]);
 const g=witness.genesis("archive",c.initial,pin);
 const record={archiveId:"archive",sequence:1,previous:g,proposalCount:2,proposalHead:c.b.digest,rosterDigest:c.roster,transitionHead:c.tip,reviewerCheckpointDigest:witness.reviewerCheckpointDigest(c.checkpoint),witnessRosterDigest:pin};
 function make(r=record){return {record:r,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,witness.witnessPayload(r),k.privateKey).toString("base64")}))};}
 const cp=make(),tip=witness.checkpointDigest(cp);
 function verify(cs=[cp],end=tip){return witness.auditWitnessedCheckpoint(x.proposalFile,"archive",c.b.digest,2,c.epochs,[],[c.transition],c.initial,c.tip,c.roster,c.checkpoint,cs,pins,pin,end);}
 function compare(a,b){return witness.compareWitnessViews("archive",a,b,pins,c.epochs,[],c.initial,pin,witness.checkpointDigest(a[a.length-1]),witness.checkpointDigest(b[b.length-1]));}
 return {c,keys,pins,pin,g,record,make,cp,tip,verify,compare};
}
test("independent witnesses and terminal reviewer checkpoint verified",t=>{const w=witnessed(all(t)),v=w.verify();assert.equal(v.witnessSignaturesChecked,2);assert.equal(v.checkpointSignaturesChecked,2);assert.equal(v.executionAllowed,false);assert.equal(v.authorization,"DENY");});
test("historical reviewer key cannot serve as witness",t=>{const w=witnessed(all(t));assert.throws(()=>witness.witnessRosterDigest("archive",[{...w.c.p.pins[0],id:"other"},w.pins[1]],w.c.epochs,[]),/non-independent/);});
test("reviewer identity cannot serve as witness",t=>{const w=witnessed(all(t));assert.throws(()=>witness.witnessRosterDigest("archive",[{...w.pins[0],id:w.c.p.pins[0].id},w.pins[1]],w.c.epochs,[]),/non-independent/);});
test("duplicate witness key denied",t=>{const w=witnessed(all(t));assert.throws(()=>witness.witnessRosterDigest("archive",[w.pins[0],{...w.pins[0],id:"other"}],w.c.epochs,[]),/non-independent/);});
test("forged witness signature denied",t=>{const w=witnessed(all(t)),cp=w.make();cp.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>w.verify([cp],witness.checkpointDigest(cp)),/witness signature mismatch/);});
test("missing witness signature denied",t=>{const w=witnessed(all(t)),cp=w.make();cp.signatures.pop();assert.throws(()=>w.verify([cp]),/two witness signatures/);});
test("wrong predecessor denied",t=>{const w=witnessed(all(t)),cp=w.make({...w.record,previous:"0".repeat(64)});assert.throws(()=>w.verify([cp]),/checkpoint continuity/);});
test("stale tip denied",t=>{const w=witnessed(all(t));assert.throws(()=>w.verify(undefined,"0".repeat(64)),/checkpoint tip mismatch/);});
test("terminal proposal binding denied even with valid witnesses",t=>{const w=witnessed(all(t)),cp=w.make({...w.record,proposalHead:"0".repeat(64)});assert.throws(()=>w.verify([cp],witness.checkpointDigest(cp)),/terminal witness binding/);});
test("two valid conflicting statements require quarantine",t=>{const w=witnessed(all(t)),cp=w.make({...w.record,proposalHead:"0".repeat(64)}),v=w.compare([w.cp],[cp]);assert.equal(v.verdict,"WITNESS_SPLIT_VIEW_QUARANTINE_REQUIRED");assert.equal(v.conflictSequence,1);assert.equal(v.incidentPersisted,false);assert.equal(v.incidentId,w.compare([cp],[w.cp]).incidentId);});
test("identical views compatible",t=>{const w=witnessed(all(t));assert.equal(w.compare([w.cp],[w.cp]).verdict,"WITNESS_VIEWS_PREFIX_COMPATIBLE_ONLY");});
test("longer compatible prefix recognized",t=>{const w=witnessed(all(t)),cp=w.make({...w.record,sequence:2,previous:w.tip});assert.equal(w.compare([w.cp],[w.cp,cp]).conflictSequence,null);});
test("proposal count rollback denied",t=>{const w=witnessed(all(t)),cp=w.make({...w.record,sequence:2,previous:w.tip,proposalCount:1});assert.throws(()=>w.verify([w.cp,cp],witness.checkpointDigest(cp)),/checkpoint continuity/);});
