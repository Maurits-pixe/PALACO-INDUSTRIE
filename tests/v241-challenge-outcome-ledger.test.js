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

const custody=require("../security/v238-independent-quarantine-custody");
function fixture238(t){
 const x=fixture237(t),keys=["custodian1","custodian2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const args=[x.pins,...x.args,x.pin],pin=custody.custodianRosterDigest("archive",pins,...args),g=custody.genesis("archive",x.pin,pin);
 const chain=[x.first,x.second],tip=attest.checkpointDigest(x.second);
 const buffers=chain.map((_,i)=>Buffer.from("archive-"+i));
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody.receiptPayload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const cp=chain[i],a=artifacts[i],r=make({archiveId:"archive",sequence:i+1,previous,checkpointDigest:attest.checkpointDigest(cp),incidentCount:cp.record.incidentCount,incidentHead:cp.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes,custodianRosterDigest:pin});receipts.push(r);previous=custody.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,ps=pins,end=previous,cpTip=tip,roster=pin){return custody.verifyCustody("archive",chain,rs,as,ps,...args,cpTip,roster,end);}
 return {x,keys,pins,args,pin,g,chain,tip,artifacts,receipts,make,verify,previous,buffers};
}

const challenge=require("../security/v239-quarantine-archive-challenge");
function fixture239(t){
 const x=fixture238(t);
 function open(ttl=30000,tip=x.previous){return challenge.createArchiveChallenge("archive",x.chain,x.receipts,x.artifacts,x.pins,...x.args,x.tip,x.pin,tip,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from(x.buffers[1])}));}
 return {x,open,responses};
}


const ledger=require("../security/v241-challenge-outcome-ledger");
function fixture241(t){
 const x=fixture239(t),z=x.x,file=path.join(z.x.x.x.dir,"ledger241.sqlite");
 const db=new ledger.ChallengeEventLedger(file,"archive");db.bootstrap(ledger.genesis("archive"));t.after(()=>db.close());
 function open(ttl=30000){return db.issue("archive",z.chain,z.receipts,z.artifacts,z.pins,...z.args,z.tip,z.pin,z.previous,ttl);}
 function audit(h=db.head()){return ledger.auditLedger(file,"archive",h.digest,h.count,z.pins,...z.args,z.pin);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,file,db,open,audit,mutate};
}
test("verified response signatures replay against independent custody pins",t=>{const x=fixture241(t),s=x.open(),v=s.complete(x.x.responses(s)),a=x.audit();assert.equal(v.responseSignaturesRecorded,true);assert.equal(a.eventsChecked,3);assert.equal(a.signaturesChecked,2);assert.equal(a.historicalArtifactBytesReverified,false);assert.equal(a.authorization,"DENY");});
test("failed response becomes terminal rejection",t=>{const x=fixture241(t),s=x.open();assert.throws(()=>s.complete([]),/two custody/);const a=x.audit();assert.equal(a.eventsChecked,3);assert.equal(a.signaturesChecked,0);assert.equal(a.unresolved,0);});
test("duplicate completion cannot append events",t=>{const x=fixture241(t),s=x.open();s.complete(x.x.responses(s));assert.throws(()=>s.complete([]),/consumed/);assert.equal(x.audit().eventsChecked,3);});
test("issued challenge flagged for review",t=>{const x=fixture241(t);x.open();assert.equal(x.audit().unresolved,1);});
test("failed finalization preserves pending event and state",t=>{const x=fixture241(t),s=x.open();x.mutate("CREATE TRIGGER deny_finalize BEFORE INSERT ON v241_events WHEN NEW.state='VERIFIED' BEGIN SELECT RAISE(ABORT,'test failure'); END;");assert.throws(()=>s.complete(x.x.responses(s)),/test failure/);assert.equal(x.audit().eventsChecked,2);assert.equal(x.audit().unresolved,1);assert.throws(()=>s.complete([]),/consumed/);});
test("event and state issuance rollback together",t=>{const x=fixture241(t);x.mutate("CREATE TRIGGER deny_issue BEFORE INSERT ON v241_events BEGIN SELECT RAISE(ABORT,'test failure'); END;");assert.throws(()=>x.open(),/test failure/);assert.equal(x.audit().eventsChecked,0);});
test("stale external head rejected",t=>{const x=fixture241(t),h=x.db.head();x.open();assert.throws(()=>x.audit(h),/external ledger head mismatch/);});
test("materialized state tampering rejected",t=>{const x=fixture241(t);x.open();x.mutate("UPDATE v241_states SET state='VERIFIED'");assert.throws(()=>x.audit(),/materialized state mismatch/);});
test("deleted materialized state rejected",t=>{const x=fixture241(t);x.open();x.mutate("DELETE FROM v241_states");assert.throws(()=>x.audit(),/materialized state incomplete/);});
test("deleted event rejected",t=>{const x=fixture241(t);x.open();x.mutate("DELETE FROM v241_events");assert.throws(()=>x.audit(),/event history incomplete/);});
test("altered event evidence rejected",t=>{const x=fixture241(t);x.open();x.mutate("UPDATE v241_events SET evidence='null'");assert.throws(()=>x.audit(),/event digest mismatch/);});
test("forged signature rejected even with recomputed event hash and head",t=>{const x=fixture241(t),s=x.open();s.complete(x.x.responses(s));const d=new DatabaseSync(x.file);let h;try{const r=d.prepare("SELECT * FROM v241_events WHERE sequence=3").get(),e=JSON.parse(r.evidence);e[0][1]=Buffer.alloc(64).toString("base64");const bytes=JSON.stringify(e),digest=createHash("sha256").update(JSON.stringify([ledger.DOMAIN,"EVENT",3,r.previous_digest,r.nonce,r.state,bytes])).digest("hex");d.prepare("UPDATE v241_events SET evidence=?,digest=? WHERE sequence=3").run(bytes,digest);d.prepare("UPDATE v241_head SET digest=?").run(digest);h={digest,count:3};}finally{d.close();}assert.throws(()=>x.audit(h),/historical response signature mismatch/);});
test("two completed challenges replay in one ledger",t=>{const x=fixture241(t),a=x.open(),b=x.open();a.complete(x.x.responses(a));b.complete(x.x.responses(b));assert.equal(x.audit().eventsChecked,6);assert.equal(x.audit().signaturesChecked,4);});
