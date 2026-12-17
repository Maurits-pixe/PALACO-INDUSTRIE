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
 const archiveFiles=chain.map((_,i)=>path.join(x.x.x.dir,"historical-"+i+".sqlite"));
 const empty=new quarantine.WitnessQuarantineRegistry(archiveFiles[0],"archive",x.x.policy);empty.bootstrap(x.x.g);empty.close();
 const full=new quarantine.WitnessQuarantineRegistry(archiveFiles[1],"archive",x.x.policy);full.bootstrap(x.x.g);
 const w=x.x.w;full.register([w.cp],[x.x.bad],w.pins,w.c.epochs,[],w.c.initial,w.pin,w.tip,witness.checkpointDigest(x.x.bad),x.x.g,0);full.close();
 const buffers=archiveFiles.map(f=>{const d=new DatabaseSync(f);try{d.exec("PRAGMA journal_mode=DELETE");}finally{d.close();}return fs.readFileSync(f);});
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody.receiptPayload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const cp=chain[i],a=artifacts[i],r=make({archiveId:"archive",sequence:i+1,previous,checkpointDigest:attest.checkpointDigest(cp),incidentCount:cp.record.incidentCount,incidentHead:cp.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes,custodianRosterDigest:pin});receipts.push(r);previous=custody.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,ps=pins,end=previous,cpTip=tip,roster=pin){return custody.verifyCustody("archive",chain,rs,as,ps,...args,cpTip,roster,end);}
 return {x,keys,pins,args,pin,g,chain,tip,artifacts,receipts,make,verify,previous,buffers,archiveFiles};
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

const checkpoint=require("../security/v242-independent-challenge-ledger-checkpoint");
function fixture242(t){
 const x=fixture241(t),z=x.x.x,s=x.open();s.complete(x.x.responses(s));
 const h=x.db.head(),keys=["ledger1","ledger2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const args=[z.pins,...z.args,z.pin],pin=checkpoint.signerRosterDigest("archive",pins,...args);
 const r={archiveId:"archive",sequence:1,previous:checkpoint.genesis("archive",z.pin,pin),eventCount:0,eventHead:ledger.genesis("archive"),custodianPin:z.pin,signerPin:pin};
 function make(record){return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,checkpoint.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 const first=make(r),second=make({...r,sequence:2,previous:checkpoint.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 const bundle={chain:z.chain,receipts:z.receipts,artifacts:z.artifacts,checkpointTip:z.tip,receiptTip:z.previous};
 function verify(cs=[first,second],bs=[bundle],tip=checkpoint.checkpointDigest(cs[cs.length-1])){return checkpoint.auditAttestedLedger(x.file,"archive",h.digest,h.count,cs,bs,pins,...args,pin,tip);}
 function compare(a,b){return checkpoint.compareViews("archive",a,b,pins,...args,pin,checkpoint.checkpointDigest(a[a.length-1]),checkpoint.checkpointDigest(b[b.length-1]));}
 return {x,z,h,keys,pins,args,pin,r,first,second,bundle,make,verify,compare};
}

const replay=require("../security/v243-historical-quarantine-archive-replay");
function fixture243(t){
 const x=fixture242(t),archives=x.z.archiveFiles.map((filename,i)=>({filename,checkpointTip:attest.checkpointDigest(x.z.chain[i])}));
 function verify(as=archives,bs=[x.bundle]){return replay.auditHistoricalArchives(x.x.file,"archive",x.h.digest,x.h.count,[x.first,x.second],bs,as,x.pins,...x.args,x.pin,checkpoint.checkpointDigest(x.second));}
 return {x,archives,verify};
}

const runtime=require("../security/v245-isolated-archive-audit-runtime");
function workerArgs(x){
 const z=x.x.z,cp=z.chain[1];
 return [z.archiveFiles[1],"archive",cp.record.incidentHead,cp.record.incidentCount,z.chain,...z.args,z.tip];
}

const provenance=require("../security/v246-verified-runtime-provenance");
const verified=require("../security/v246-verified-archive-audit-runtime");
const root=fs.realpathSync(path.join(__dirname,"../security"));
function candidate(){const m=provenance.measureCandidate(root);return {m,p:provenance.manifestDigest(m)};}
function staged(t){
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v246-test-")));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 for(const name of provenance.FILES)fs.copyFileSync(path.join(root,name),path.join(dir,name));
 return dir;
}

const signed=require("../security/v247-signed-runtime-manifest");
function fixture247(t){
 const x=fixture243(t),{m}=candidate(),keys=["runtime1","runtime2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const forbidden=[],rosterPin=signed.rosterDigest(pins,forbidden),commit="a".repeat(40);
 function make(record){return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,signed.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({generation:1,previous:signed.genesis(rosterPin),commit:"b".repeat(40),manifestDigest:provenance.manifestDigest(m),rosterDigest:rosterPin});
 const second=make({generation:2,previous:signed.recordDigest(first),commit,manifestDigest:provenance.manifestDigest(m),rosterDigest:rosterPin});
 const gate={chain:[first,second],manifest:m,pins,forbidden,rosterPin,terminalPin:signed.recordDigest(second),expectedGeneration:2,expectedCommit:commit};
 function verify(g=gate){return signed.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);}
 function full(g=gate){const q=x.x;return replay.auditSignedHistoricalArchives(g,q.x.file,"archive",q.h.digest,q.h.count,[q.first,q.second],[q.bundle],x.archives,q.pins,...q.args,q.pin,checkpoint.checkpointDigest(q.second));}
 return {x,keys,gate,first,second,make,verify,full};
}

const registry248=require("../security/v248-durable-runtime-generation-registry");
function fixture248(t){
 const x=fixture247(t),file=path.join(path.dirname(x.x.archives[0].filename),"runtime248.sqlite"),pin=x.gate.rosterPin,g=signed.genesis(pin);
 const db=new registry248.RuntimeGenerationRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const one={...x.gate,chain:[x.first],terminalPin:signed.recordDigest(x.first),expectedGeneration:1,expectedCommit:x.first.record.commit};
 function first(){return db.register(one,g,0);}
 function second(){return db.register(x.gate,one.terminalPin,1);}
 function audit(gate=x.gate,head=x.gate.terminalPin,n=2){return registry248.auditRegistry(file,pin,head,n,gate);}
 return {x,file,pin,g,db,one,first,second,audit};
}
test("exact successors persist and signatures replay",t=>{const x=fixture248(t);x.first();x.second();const a=x.audit();assert.equal(a.storedGenerationsChecked,2);assert.equal(a.historicalSignaturesReverified,true);assert.equal(a.authorization,"DENY");});
test("skipped generation denied",t=>{const x=fixture248(t);assert.throws(()=>x.db.register(x.x.gate,x.g,0),/exact next/);});
test("stale writer denied",t=>{const x=fixture248(t);x.first();assert.throws(()=>x.first(),/external runtime registry head mismatch/);});
test("older gate denied against latest anchor",t=>{const x=fixture248(t);x.first();x.second();assert.throws(()=>x.audit(x.one),/not current/);});
test("older gate and stale anchor denied against current database",t=>{const x=fixture248(t);x.first();x.second();assert.throws(()=>x.audit(x.one,x.one.terminalPin,1),/external runtime registry head mismatch/);});
test("conflicting signed prefix denied",t=>{const x=fixture248(t);x.first();const a=x.x.make({...x.x.first.record,commit:"c".repeat(40)}),b=x.x.make({...x.x.second.record,previous:signed.recordDigest(a)}),gate={...x.x.gate,chain:[a,b],terminalPin:signed.recordDigest(b)};assert.throws(()=>x.db.register(gate,x.one.terminalPin,1),/conflicting runtime generation/);});
test("forged successor denied",t=>{const x=fixture248(t);x.first();x.x.second.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.second(),/runtime signature mismatch/);});
test("deleted generation detected",t=>{const x=fixture248(t);x.first();x.second();const d=new DatabaseSync(x.file);try{d.exec("DELETE FROM v248_generations WHERE generation=1");}finally{d.close();}assert.throws(()=>x.audit(),/history incomplete/);});
test("reopened registry retains generation",t=>{const x=fixture248(t);x.first();x.second();const d=new registry248.RuntimeGenerationRegistry(x.file,x.pin);try{assert.throws(()=>d.register(x.one,x.g,0),/external runtime registry head mismatch/);}finally{d.close();}assert.equal(x.audit().generation,2);});
test("duplicate bootstrap denied",t=>{const x=fixture248(t);assert.throws(()=>x.db.bootstrap(x.g),/already initialized/);});
test("registered historical route executes verified archives",t=>{const x=fixture248(t);x.first();x.second();const q=x.x.x.x,v=registry248.auditRegisteredHistoricalArchives(x.file,x.pin,x.x.gate.terminalPin,2,x.x.gate,q.x.file,"archive",q.h.digest,q.h.count,[q.first,q.second],[q.bundle],x.x.x.archives,q.pins,...q.args,q.pin,checkpoint.checkpointDigest(q.second));assert.equal(v.archivesChecked,2);assert.equal(v.registeredRuntimeGeneration,2);assert.equal(v.runtimeRegistryReverified,true);assert.equal(v.authorization,"DENY");});
test("missing database audit does not create file",t=>{const x=fixture248(t),f=x.file+".missing";assert.throws(()=>registry248.auditRegistry(f,x.pin,x.one.terminalPin,1,x.one));assert.equal(fs.existsSync(f),false);});
