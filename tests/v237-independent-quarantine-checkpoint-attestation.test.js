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

const quarantine=require("../security/v236-durable-witness-quarantine-registry");
function fixture236(t){
 const x=all(t),w=witnessed(x),file=path.join(x.dir,"quarantine.sqlite"),policy=quarantine.policyDigest("archive",w.pins,w.c.epochs,[],w.c.initial,w.pin),g=quarantine.genesis("archive",policy);
 const db=new quarantine.WitnessQuarantineRegistry(file,"archive",policy);db.bootstrap(g);t.after(()=>db.close());
 const bad=w.make({...w.record,proposalHead:"0".repeat(64)});
 function append(head=g,count=0,left=[w.cp],right=[bad]){return db.register(left,right,w.pins,w.c.epochs,[],w.c.initial,w.pin,witness.checkpointDigest(left[left.length-1]),witness.checkpointDigest(right[right.length-1]),head,count);}
 function audit(head=g,count=0,p=policy){return quarantine.auditQuarantine(file,"archive",p,head,count,w.pins,w.c.epochs,[],w.c.initial,w.pin);}
 return {x,w,file,policy,g,db,bad,append,audit};
}

const attest=require("../security/v237-independent-quarantine-checkpoint-attestation");
function fixture237(t){
 const x=fixture236(t),v=x.append(),keys=["attestor1","attestor2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const args=[x.w.pins,x.w.c.epochs,[],x.w.c.initial,x.w.pin],pin=attest.attestorRosterDigest("archive",pins,...args);
 const g=attest.genesis("archive",x.policy,pin);
 const r={archiveId:"archive",sequence:1,previous:g,incidentCount:0,incidentHead:x.g,quarantinePolicy:x.policy,attestorRosterDigest:pin};
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 const first=make(r),second=make({...r,sequence:2,previous:attest.checkpointDigest(first),incidentCount:1,incidentHead:v.digest});
 function verify(chain=[first,second],tip=attest.checkpointDigest(chain[chain.length-1])){return attest.auditAttestedQuarantine(x.file,"archive",v.digest,1,chain,pins,...args,pin,tip);}
 function compare(a,b){return attest.compareCheckpointViews("archive",a,b,pins,...args,pin,attest.checkpointDigest(a[a.length-1]),attest.checkpointDigest(b[b.length-1]));}
 return {x,v,keys,pins,args,pin,g,r,first,second,make,verify,compare};
}
test("two signed checkpoints and historical prefixes verified",t=>{const x=fixture237(t),v=x.verify();assert.equal(v.checkpointsChecked,2);assert.equal(v.attestorSignaturesChecked,4);assert.equal(v.historicalPrefixesChecked,true);assert.equal(v.externalCustodyVerified,false);assert.equal(v.authorization,"DENY");});
test("witness key reuse denied",t=>{const x=fixture237(t);assert.throws(()=>attest.attestorRosterDigest("archive",[{...x.x.w.pins[0],id:"other"},x.pins[1]],...x.args),/non-independent/);});
test("historical reviewer identity reuse denied",t=>{const x=fixture237(t);assert.throws(()=>attest.attestorRosterDigest("archive",[{...x.pins[0],id:x.x.w.c.p.pins[0].id},x.pins[1]],...x.args),/non-independent/);});
test("duplicate attestor key denied",t=>{const x=fixture237(t);assert.throws(()=>attest.attestorRosterDigest("archive",[x.pins[0],{...x.pins[0],id:"other"}],...x.args),/non-independent/);});
test("forged attestation denied",t=>{const x=fixture237(t);x.second.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.verify(),/attestor signature mismatch/);});
test("missing attestation denied",t=>{const x=fixture237(t);x.second.signatures.pop();assert.throws(()=>x.verify(),/two attestor signatures/);});
test("stale tip denied",t=>{const x=fixture237(t);assert.throws(()=>x.verify(undefined,"0".repeat(64)),/checkpoint tip mismatch/);});
test("incorrect predecessor denied",t=>{const x=fixture237(t),cp=x.make({...x.second.record,previous:"0".repeat(64)});assert.throws(()=>x.verify([x.first,cp]),/checkpoint continuity/);});
test("wrong terminal incident head denied",t=>{const x=fixture237(t),cp=x.make({...x.second.record,incidentHead:"0".repeat(64)});assert.throws(()=>x.verify([x.first,cp]),/terminal checkpoint binding/);});
test("wrong historical incident prefix denied",t=>{const x=fixture237(t),other=x.x.w.make({...x.x.w.record,proposalHead:"f".repeat(64)}),z=x.x.append(x.v.digest,1,[x.x.w.cp],[other]);const a=x.make({...x.r,incidentCount:1,incidentHead:"0".repeat(64)}),b=x.make({...x.r,sequence:2,previous:attest.checkpointDigest(a),incidentCount:2,incidentHead:z.digest});assert.throws(()=>attest.auditAttestedQuarantine(x.x.file,"archive",z.digest,2,[a,b],x.pins,...x.args,x.pin,attest.checkpointDigest(b)),/historical checkpoint prefix/);});
test("same count different head denied within chain",t=>{const x=fixture237(t),a=x.make({...x.r,incidentCount:1,incidentHead:x.v.digest}),b=x.make({...a.record,sequence:2,previous:attest.checkpointDigest(a),incidentHead:"0".repeat(64)});assert.throws(()=>x.compare([a,b],[a]),/checkpoint continuity/);});
test("two valid conflicting checkpoint views require quarantine",t=>{const x=fixture237(t),b=x.make({...x.second.record,incidentHead:"f".repeat(64)}),v=x.compare([x.first,x.second],[x.first,b]);assert.equal(v.conflictSequence,2);assert.equal(v.verdict,"QUARANTINE_CHECKPOINT_SPLIT_VIEW_REQUIRED");assert.equal(v.incidentId,x.compare([x.first,b],[x.first,x.second]).incidentId);});
test("compatible prefix not a conflict",t=>{const x=fixture237(t);assert.equal(x.compare([x.first],[x.first,x.second]).conflictSequence,null);});
