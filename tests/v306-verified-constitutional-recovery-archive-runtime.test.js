const {performance}=require("node:perf_hooks");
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

const lease=require("../security/v249-runtime-execution-lease");
function fixture249(t){
 const x=fixture248(t);x.first();x.second();
 const q=x.x.x.x,args=[q.x.file,"archive",q.h.digest,q.h.count,[q.first,q.second],[q.bundle],x.x.x.archives,q.pins,...q.args,q.pin,checkpoint.checkpointDigest(q.second)];
 function run(a=args){return lease.auditWithLease(x.file,x.pin,x.x.gate.terminalPin,2,x.x.gate,...a);}
 function rows(){const d=new DatabaseSync(x.file,{readOnly:true});try{return d.prepare("SELECT * FROM v249_leases ORDER BY rowid").all();}finally{d.close();}}
 function mutate(sql){const d=new DatabaseSync(x.file);try{d.exec(sql);}finally{d.close();}}
 return {x,args,run,rows,mutate};
}

const ledger250=require("../security/v250-runtime-lease-ledger");
function fixture250(t){
 const x=fixture249(t);
 function head(){const d=new DatabaseSync(x.x.file,{readOnly:true});try{return d.prepare("SELECT sequence,digest FROM v250_head WHERE id=1").get();}finally{d.close();}}
 function audit(h=head()){return ledger250.audit(x.x.file,x.x.pin,h.digest,h.sequence);}
 function pending(){x.run();x.mutate("CREATE TRIGGER reject_final BEFORE UPDATE ON v249_leases BEGIN SELECT RAISE(ABORT,'synthetic finalization failure'); END;");assert.throws(()=>x.run(),/synthetic finalization failure/);return x.rows()[1];}
 function proposal(){
 const row=pending(),h=head(),keys=["recovery1","recovery2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=x.x.x.gate.pins.map(p=>createHash("sha256").update(require("node:crypto").createPublicKey(p.publicKeyPem).export({type:"spki",format:"der"})).digest("hex")),pin=ledger250.reviewerDigest(pins,forbidden);
 const r={action:"PROPOSE_ABANDON_PENDING_LEASE",roster:x.x.pin,leaseHead:h.digest,nonce:row.nonce,binding:row.binding,generation:row.generation,runtimeHead:row.head};
 function make(record=r){return {record,signatures:keys.map(k=>({reviewerId:k.id,signature:sign(null,ledger250.recoveryPayload(record),k.privateKey).toString("base64")}))};}
 function verify(p=make()){return ledger250.verifyRecovery(x.x.file,x.x.pin,h.digest,h.sequence,p,pins,forbidden,pin);}
 return {r,make,verify,keys,pins,forbidden,pin,h};
 }
 return {x,head,audit,pending,proposal};
}

const proposals251=require("../security/v251-durable-lease-recovery-proposals");
function fixture251(t){
 const x=fixture250(t),p=x.proposal(),runtimePins=x.x.x.x.gate.pins;
 const file=path.join(path.dirname(x.x.x.file),"recovery251.sqlite"),pin=x.x.x.pin,g=proposals251.genesis(pin,p.pin);
 const db=new proposals251.RecoveryProposalRegistry(file,pin,p.pin);db.bootstrap(g);t.after(()=>db.close());
 const keys=["checkpoint1","checkpoint2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const signers=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const signerPin=proposals251.checkpointRoster(signers,p.pins,runtimePins,p.forbidden);
 function register(head=g,count=0,proposal=p.make()){return db.register(x.x.x.file,p.h.digest,p.h.sequence,proposal,p.pins,p.forbidden,head,count);}
 function make(head,count,changes={}){const record={runtimeRoster:pin,reviewerPin:p.pin,signerPin,leaseHead:p.h.digest,leaseCount:p.h.sequence,proposalHead:head,proposalCount:count,...changes};return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,proposals251.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 function audit(cp){return proposals251.auditAttested(file,x.x.x.file,pin,p.pin,p.pins,p.forbidden,runtimePins,signers,signerPin,cp);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,file,pin,g,db,register,make,audit,mutate,signers,runtimePins,keys,signerPin};
}

const history252=require("../security/v252-historical-lease-recovery-replay");
function fixture252(t){
 const x=fixture251(t),r=x.register(),latest=x.make(r.digest,1),gate=x.x.x.x.x.gate;
 function make(record){return {record,signatures:x.keys.map(k=>({signerId:k.id,signature:sign(null,history252.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:history252.genesis(x.pin,x.p.pin,x.signerPin),checkpoint:{...latest.record,leaseCount:0,leaseHead:ledger250.genesis(x.pin),proposalCount:0,proposalHead:x.g}});
 const second=make({sequence:2,previous:history252.checkpointDigest(first),checkpoint:latest.record});
 function audit(chain=[first,second],terminal=history252.checkpointDigest(chain[chain.length-1]),cp=latest,g=gate){return history252.auditHistory(x.file,x.x.x.x.file,x.pin,x.p.pin,x.p.pins,x.p.forbidden,g,x.signers,x.signerPin,chain,terminal,cp);}
 return {x,r,latest,gate,first,second,make,audit};
}

const quarantine253=require("../security/v253-recovery-checkpoint-quarantine");
function fixture253(t){
 const x=fixture252(t),p={pin:x.x.pin,reviewerPin:x.x.p.pin,signerPin:x.x.signerPin,runtimePins:x.gate.pins,runtimeForbidden:x.gate.forbidden,reviewers:x.x.p.pins,forbidden:x.x.p.forbidden,signers:x.x.signers};
 const pin=quarantine253.policy(p),g=quarantine253.genesis(pin),file=path.join(path.dirname(x.x.file),"quarantine253.sqlite"),db=new quarantine253.RecoveryQuarantineRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,checkpoint:{...x.second.record.checkpoint,leaseHead:"f".repeat(64)}})];
 function tip(c){return history252.checkpointDigest(c[c.length-1]);}
 function register(h=g,n=0,a=left,b=right){return db.register(p,a,b,tip(a),tip(b),h,n);}
 function audit(h=g,n=0){return quarantine253.audit(file,p,pin,h,n);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,g,file,db,left,right,tip,register,audit,mutate};
}

const attest254=require("../security/v254-independent-recovery-quarantine-attestation");
function fixture254(t){
 const x=fixture253(t),r=x.register(),keys=["quarantine-attestor1","quarantine-attestor2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest254.roster(x.p,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest254.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest254.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest254.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function audit(chain=[first,second],terminal=attest254.checkpointDigest(chain[chain.length-1]),head=r.digest,count=1){return attest254.auditAttested(x.file,x.p,x.pin,head,count,pins,pin,chain,terminal);}
 return {x,r,keys,pins,pin,first,second,make,audit};
}

const custody255=require("../security/v255-independent-recovery-quarantine-custody");
function fixture255(t){
 const x=fixture254(t),keys=["recovery-custodian1","recovery-custodian2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody255.roster(x.x.p,x.pins,x.pin,pins);
 const chain=[x.first,x.second],tip=attest254.checkpointDigest(x.second),g=custody255.genesis(x.x.pin,x.pin,pin);
 const files=chain.map((_,i)=>path.join(path.dirname(x.x.file),"recovery-archive-"+i+".sqlite"));
 const empty=new quarantine253.RecoveryQuarantineRegistry(files[0],x.x.pin);empty.bootstrap(x.x.g);empty.close();
 const full=new quarantine253.RecoveryQuarantineRegistry(files[1],x.x.pin);full.bootstrap(x.x.g);full.register(x.x.p,x.x.left,x.x.right,x.x.tip(x.x.left),x.x.tip(x.x.right),x.x.g,0);full.close();
 const buffers=files.map(f=>{const d=new DatabaseSync(f);try{d.exec("PRAGMA journal_mode=DELETE");}finally{d.close();}return fs.readFileSync(f);});
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody255.payload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:x.x.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest254.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody255.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous,cpTip=tip,roster=pin){return custody255.verifyCustody(x.x.p,x.pins,x.pin,chain,cpTip,pins,roster,rs,as,end);}
 return {x,keys,pins,pin,chain,tip,g,artifacts,receipts,previous,make,verify,files,buffers};
}

const challenge256=require("../security/v256-recovery-quarantine-archive-challenge");
function fixture256(t){
 const x=fixture255(t);
 function open(seq=2,ttl=30000){return challenge256.createChallenge(x.x.x.p,x.x.pins,x.x.pin,x.chain,x.tip,x.pins,x.pin,x.receipts,x.artifacts,x.previous,seq,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge256.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from(x.buffers[s.challenge.artifactSequence-1])}));}
 return {x,open,responses};
}

const registry257=require("../security/v257-durable-recovery-archive-challenge-registry");
function fixture257(t){
 const x=fixture256(t),z=x.x,p=z.x.x.p,pin=quarantine253.policy(p),file=path.join(path.dirname(z.x.x.file),"challenge257.sqlite"),db=new registry257.DurableRecoveryChallengeRegistry(file,pin);db.bootstrap(registry257.genesis(pin));t.after(()=>db.close());
 function open(seq=2,ttl=30000){return db.issue(p,z.x.pins,z.x.pin,z.chain,z.tip,z.pins,z.pin,z.receipts,z.artifacts,z.previous,seq,ttl);}
 function audit(h=db.head()){return registry257.audit(file,pin,h.digest,h.count);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,file,db,open,audit,mutate};
}

const evidence258=require("../security/v258-historical-recovery-challenge-response-evidence");
function fixture258(t){
 const x=fixture257(t),z=x.x.x,b={p:x.p,attestors:z.x.pins,attestorPin:z.x.pin,chain:z.chain,checkpointTip:z.tip,custodians:z.pins,custodianPin:z.pin,receipts:z.receipts,artifacts:z.artifacts,receiptTip:z.previous};
 function audit(bs=[b],h=x.db.head()){return evidence258.auditResponses(x.file,x.pin,h.digest,h.count,bs);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v257_events ORDER BY sequence").all();let prev=registry257.genesis(x.pin);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry257.DOMAIN,"EVENT",r.sequence,prev,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v257_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(prev,r.evidence,digest,r.sequence);prev=digest;}d.prepare("UPDATE v257_head SET digest=?").run(prev);}finally{d.close();}}
 return {x,b,audit,rewrite};
}

const attest259=require("../security/v259-independent-recovery-challenge-ledger-attestation");
function fixture259(t){
 const x=fixture258(t),s=x.x.open();s.complete(x.x.x.responses(s));
 const keys=["ledger-witness1","ledger-witness2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),policy=x.x.pin,pin=attest259.roster(x.x.p,[x.b],pins),h=x.x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest259.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest259.genesis(policy,pin),policy,witnessPin:pin,eventCount:0,eventHead:registry257.genesis(policy)});
 const second=make({...first.record,sequence:2,previous:attest259.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest259.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=h.digest,count=h.count){return attest259.auditAttested(x.x.file,x.x.p,policy,head,count,[x.b],pins,pin,c,end);}
 function compare(a,b){return attest259.compare(x.x.p,[x.b],pins,pin,a,b,tip(a),tip(b));}
 return {x,keys,pins,policy,pin,h,first,second,make,tip,audit,compare};
}

const replay260=require("../security/v260-historical-recovery-archive-replay");
function fixtureArchive260(t){
 const x=fixture259(t),z=x.x.x.x.x,archives=z.files.map((filename,i)=>({filename,checkpointTip:attest254.checkpointDigest(z.chain[i])}));
 function audit(as=archives,bs=[x.x.b]){return replay260.auditArchives(x.x.x.file,x.x.x.p,x.policy,x.h.digest,x.h.count,bs,x.pins,x.pin,[x.first,x.second],x.tip([x.second]),as);}
 return {x,z,archives,audit};
}

const runtime261=require("../security/v261-verified-recovery-archive-runtime");
const provenance261=require("../security/v261-recovery-runtime-provenance");
function fixture261(t){
 const x=fixtureArchive260(t),q=x.x;
 const args=[q.x.x.file,q.x.x.p,q.policy,q.h.digest,q.h.count,[q.x.b],q.pins,q.pin,[q.first,q.second],q.tip([q.second]),x.archives];
 const root=fs.realpathSync(path.join(__dirname,"../security")),manifest=provenance261.measureCandidate(root),pin=provenance261.manifestDigest(manifest);
 function audit(a=args,m=manifest,p=pin,ttl=30000){return runtime261.auditVerified(a,m,p,ttl);}
 return {x,args,root,manifest,pin,audit};
}

const signed262=require("../security/v262-signed-recovery-runtime-manifest");
function fixture262(t){
 const x=fixture261(t),keys=["recovery-runtime1","recovery-runtime2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],rosterPin=signed262.rosterDigest(pins,forbidden);
 function make(record){return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,signed262.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({generation:1,previous:signed262.genesis(rosterPin),commit:"a".repeat(40),manifestDigest:x.pin,rosterDigest:rosterPin});
 const second=make({...first.record,generation:2,previous:signed262.recordDigest(first),commit:"b".repeat(40)});
 const gate={chain:[first,second],manifest:x.manifest,pins,forbidden,rosterPin,terminalPin:signed262.recordDigest(second),expectedGeneration:2,expectedCommit:second.record.commit};
 function verify(g=gate){return signed262.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);}
 function audit(g=gate,a=x.args){return signed262.auditSignedRuntime(a,g);}
 return {x,keys,pins,first,second,gate,make,verify,audit};
}

const registry263=require("../security/v263-durable-recovery-runtime-generation-registry");
function fixture263(t){
 const x=fixture262(t),pin=x.gate.rosterPin,g=signed262.genesis(pin),file=path.join(path.dirname(x.x.args[0]),"runtime263.sqlite"),db=new registry263.RuntimeGenerationRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const first={...x.gate,chain:[x.first],terminalPin:signed262.recordDigest(x.first),expectedGeneration:1,expectedCommit:x.first.record.commit};
 function register(){db.register(first,g,0);return db.register(x.gate,first.terminalPin,1);}
 function audit(gate=x.gate,head=gate.terminalPin,n=gate.expectedGeneration){return registry263.auditRegistry(file,pin,head,n,gate);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,pin,g,file,db,first,register,audit,mutate};
}

const lease264=require("../security/v264-recovery-runtime-execution-lease");
function fixture264(t){
 const x=fixture263(t);x.register();
 const head=x.x.gate.terminalPin;
 function run(args=x.x.x.args,ttl=30000){return lease264.auditWithLease(x.file,x.pin,head,2,x.x.gate,args,ttl);}
 function audit(){return lease264.auditLeases(x.file,x.pin,head,2);}
 function third(){const c=x.x.make({...x.x.second.record,generation:3,previous:head,commit:"c".repeat(40)});return {...x.x.gate,chain:[...x.x.gate.chain,c],terminalPin:signed262.recordDigest(c),expectedGeneration:3,expectedCommit:c.record.commit};}
 return {x,head,run,audit,third};
}

const ledger265=require("../security/v265-recovery-runtime-lease-ledger");
function fixture265(t){
 const x=fixture264(t),file=x.x.file,pin=x.x.pin;
 function head(){const d=new DatabaseSync(file,{readOnly:true});try{return d.prepare("SELECT digest,sequence FROM v265_head").get();}finally{d.close();}}
 function audit(h=head()){return ledger265.audit(file,pin,h.digest,h.sequence);}
 function pending(){x.run();x.x.mutate("CREATE TRIGGER reject_final BEFORE UPDATE ON v264_leases BEGIN SELECT RAISE(ABORT,'synthetic final failure'); END;");assert.throws(()=>x.run(),/synthetic final failure/);}
 function proposal(){const d=new DatabaseSync(file,{readOnly:true});let s;try{s=d.prepare("SELECT * FROM v264_leases WHERE state='PENDING'").get();}finally{d.close();}
 const h=head(),keys=["lease-review1","lease-review2"].map(id=>({id,...generateKeyPairSync("ed25519")})),pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],reviewerPin=ledger265.reviewerDigest(pins,forbidden);
 const record={action:"PROPOSE_ABANDON_PENDING_LEASE",binding:s.binding,generation:s.generation,leaseCount:h.sequence,leaseHead:h.digest,nonce:s.nonce,reviewerPin,roster:pin,runtimeHead:s.head};
 const p={record,signatures:keys.map(k=>({reviewerId:k.id,signature:sign(null,ledger265.recoveryPayload(record),k.privateKey).toString("base64")}))};
 function verify(){return ledger265.verifyRecovery(file,pin,h.digest,h.sequence,p,pins,forbidden,reviewerPin);}
 return {p,pins,forbidden,reviewerPin,verify};}
 return {x,file,pin,head,audit,pending,proposal};
}

const registry266=require("../security/v266-durable-recovery-proposal-registry");
function fixture266(t){
 const x=fixture265(t);x.pending();const p=x.proposal(),h=x.head(),pin=x.pin,reviewerPin=p.reviewerPin,g=registry266.genesis(pin,reviewerPin),file=path.join(path.dirname(x.file),"proposal266.sqlite"),db=new registry266.RecoveryProposalRegistry(file,pin,reviewerPin);db.bootstrap(g);t.after(()=>db.close());
 const runtimePins=x.x.x.x.gate.pins,keys=["proposal-checkpoint1","proposal-checkpoint2"].map(id=>({id,...generateKeyPairSync("ed25519")})),signers=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),signerPin=registry266.checkpointRoster(signers,p.pins,runtimePins,p.forbidden);
 function register(head=g,count=0){return db.register(x.file,h.digest,h.sequence,p.p,p.pins,p.forbidden,head,count);}
 function make(head,count,changes={}){const record={leaseCount:h.sequence,leaseHead:h.digest,proposalCount:count,proposalHead:head,reviewerPin,runtimeRoster:pin,signerPin,...changes};return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,registry266.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 function audit(cp){return registry266.auditAttested(file,x.file,pin,reviewerPin,p.pins,p.forbidden,runtimePins,signers,signerPin,cp);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,h,pin,reviewerPin,g,file,db,runtimePins,signers,signerPin,register,make,audit,mutate,keys};
}

const history267=require("../security/v267-historical-recovery-proposal-replay");
function fixture267(t){
 const x=fixture266(t),r=x.register(),latest=x.make(r.digest,1),gate=x.x.x.x.x.gate;
 function make(record){return {record,signatures:x.keys.map(k=>({signerId:k.id,signature:sign(null,history267.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:history267.genesis(x.pin,x.reviewerPin,x.signerPin),checkpoint:{...latest.record,leaseCount:0,leaseHead:ledger265.genesis(x.pin),proposalCount:0,proposalHead:x.g}});
 const second=make({sequence:2,previous:history267.checkpointDigest(first),checkpoint:latest.record});
 function tip(c){return history267.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),cp=latest){return history267.auditHistory(x.file,x.x.file,x.pin,x.reviewerPin,x.p.pins,x.p.forbidden,gate,x.signers,x.signerPin,c,end,cp);}
 return {x,r,latest,gate,first,second,make,tip,audit};
}

const quarantine268=require("../security/v268-dual-ledger-conflict-quarantine");
function fixture268(t){
 const x=fixture267(t),q=x.x,p={pin:q.pin,reviewerPin:q.reviewerPin,signerPin:q.signerPin,runtimePins:x.gate.pins,runtimeForbidden:x.gate.forbidden,reviewers:q.p.pins,forbidden:q.p.forbidden,signers:q.signers},pin=quarantine268.policy(p),g=quarantine268.genesis(pin),file=path.join(path.dirname(q.file),"quarantine268.sqlite"),db=new quarantine268.RecoveryQuarantineRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,checkpoint:{...x.second.record.checkpoint,leaseHead:"f".repeat(64)}})];
 function register(head=g,count=0,a=left,b=right){return db.register(p,a,b,x.tip(a),x.tip(b),head,count);}
 function audit(head=g,count=0){return quarantine268.audit(file,p,pin,head,count);}
 function gate(head=g,count=0){return quarantine268.auditUnconflictedHistory(file,p,pin,head,count,q.file,q.x.file,q.pin,q.reviewerPin,q.p.pins,q.p.forbidden,x.gate,q.signers,q.signerPin,left,x.tip(left),x.latest);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,g,file,db,left,right,register,audit,gate,mutate};
}

const attest269=require("../security/v269-independent-dual-ledger-quarantine-attestation");
function fixture269(t){
 const x=fixture268(t),r=x.register(),keys=["dual-attestor1","dual-attestor2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest269.roster(x.p,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest269.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest269.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest269.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function tip(c){return attest269.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=r.digest,count=1){return attest269.auditAttested(x.file,x.p,x.pin,head,count,pins,pin,c,end);}
 return {x,r,keys,pins,pin,first,second,make,tip,audit};
}

const custody270=require("../security/v270-independent-dual-ledger-quarantine-custody");
function fixture270(t){
 const x=fixture269(t),keys=["dual-custodian1","dual-custodian2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody270.roster(x.x.p,x.pins,x.pin,pins);
 const chain=[x.first,x.second],tip=x.tip(chain),g=custody270.genesis(x.x.pin,x.pin,pin);
 const files=chain.map((_,i)=>path.join(path.dirname(x.x.file),"dual-archive-"+i+".sqlite"));
 const empty=new quarantine268.RecoveryQuarantineRegistry(files[0],x.x.pin);empty.bootstrap(x.x.g);empty.close();
 const full=new quarantine268.RecoveryQuarantineRegistry(files[1],x.x.pin);full.bootstrap(x.x.g);full.register(x.x.p,x.x.left,x.x.right,x.x.x.tip(x.x.left),x.x.x.tip(x.x.right),x.x.g,0);full.close();
 const buffers=files.map(f=>{const d=new DatabaseSync(f);try{d.exec("PRAGMA journal_mode=DELETE");}finally{d.close();}return fs.readFileSync(f);});
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody270.payload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:x.x.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest269.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody270.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous,cpTip=tip,roster=pin){return custody270.verifyCustody(x.x.p,x.pins,x.pin,chain,cpTip,pins,roster,rs,as,end);}
 return {x,keys,pins,pin,chain,tip,g,artifacts,receipts,previous,make,verify,files,buffers};
}

const challenge271=require("../security/v271-dual-ledger-quarantine-archive-challenge");
function fixture271(t){
 const x=fixture270(t);
 function open(seq=2,ttl=30000){return challenge271.createChallenge(x.x.x.p,x.x.pins,x.x.pin,x.chain,x.tip,x.pins,x.pin,x.receipts,x.artifacts,x.previous,seq,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge271.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from(x.buffers[s.challenge.artifactSequence-1])}));}
 return {x,open,responses};
}

const registry272=require("../security/v272-durable-dual-ledger-archive-challenge-registry");
function fixture272(t){
 const x=fixture271(t),z=x.x,p=z.x.x.p,pin=quarantine268.policy(p),file=path.join(path.dirname(z.x.x.file),"challenge272.sqlite"),db=new registry272.DurableRecoveryChallengeRegistry(file,pin);db.bootstrap(registry272.genesis(pin));t.after(()=>db.close());
 function open(seq=2,ttl=30000){return db.issue(p,z.x.pins,z.x.pin,z.chain,z.tip,z.pins,z.pin,z.receipts,z.artifacts,z.previous,seq,ttl);}
 function audit(h=db.head()){return registry272.audit(file,pin,h.digest,h.count);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,file,db,open,audit,mutate};
}

const evidence273=require("../security/v273-historical-dual-ledger-challenge-response-evidence");
function fixture273(t){
 const x=fixture272(t),z=x.x.x,b={p:x.p,attestors:z.x.pins,attestorPin:z.x.pin,chain:z.chain,checkpointTip:z.tip,custodians:z.pins,custodianPin:z.pin,receipts:z.receipts,artifacts:z.artifacts,receiptTip:z.previous};
 function audit(bs=[b],h=x.db.head(),callback){return evidence273.auditResponses(x.file,x.pin,h.digest,h.count,bs,callback);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v272_events ORDER BY sequence").all();let previous=registry272.genesis(x.pin);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry272.DOMAIN,"EVENT",r.sequence,previous,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v272_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(previous,r.evidence,digest,r.sequence);previous=digest;}d.prepare("UPDATE v272_head SET digest=?").run(previous);}finally{d.close();}}
 return {x,b,audit,rewrite};
}

const attest274=require("../security/v274-independent-dual-ledger-challenge-attestation");
function fixture274(t){
 const x=fixture273(t),s=x.x.open();s.complete(x.x.x.responses(s));
 const keys=["dual-ledger-witness1","dual-ledger-witness2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),policy=x.x.pin,pin=attest274.roster(x.x.p,[x.b],pins),h=x.x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest274.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest274.genesis(policy,pin),policy,witnessPin:pin,eventCount:0,eventHead:registry272.genesis(policy)});
 const second=make({...first.record,sequence:2,previous:attest274.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest274.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=h.digest,count=h.count){return attest274.auditAttested(x.x.file,x.x.p,policy,head,count,[x.b],pins,pin,c,end);}
 function compare(a,b){return attest274.compare(x.x.p,[x.b],pins,pin,a,b,tip(a),tip(b));}
 return {x,keys,pins,policy,pin,h,first,second,make,tip,audit,compare};
}

const replay275=require("../security/v275-historical-dual-ledger-archive-replay");
function fixture275(t){
 const x=fixture274(t),z=x.x.x.x.x,archives=z.files.map((filename,i)=>({filename,checkpointTip:attest269.checkpointDigest(z.chain[i])}));
 function audit(as=archives,bs=[x.x.b]){return replay275.auditArchives(x.x.x.file,x.x.x.p,x.policy,x.h.digest,x.h.count,bs,x.pins,x.pin,[x.first,x.second],x.tip([x.second]),as);}
 return {x,z,archives,audit};
}

const runtime276=require("../security/v276-verified-dual-ledger-archive-runtime");
const provenance276=require("../security/v276-dual-ledger-runtime-provenance");
function fixture276(t){
 const x=fixture275(t),q=x.x;
 const args=[q.x.x.file,q.x.x.p,q.policy,q.h.digest,q.h.count,[q.x.b],q.pins,q.pin,[q.first,q.second],q.tip([q.second]),x.archives];
 const root=fs.realpathSync(path.join(__dirname,"../security")),manifest=provenance276.measureCandidate(root),pin=provenance276.manifestDigest(manifest);
 function audit(a=args,m=manifest,p=pin,ttl=30000){return runtime276.auditVerified(a,m,p,ttl);}
 return {x,args,root,manifest,pin,audit};
}
const signed277=require("../security/v277-signed-dual-ledger-runtime-manifest");
function fixture277(t){
 const x=fixture276(t),keys=["dual-ledger-runtime277-1","dual-ledger-runtime277-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],rosterPin=signed277.rosterDigest(pins,forbidden);
 function make(record){return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,signed277.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({generation:1,previous:signed277.genesis(rosterPin),commit:"a".repeat(40),manifestDigest:x.pin,rosterDigest:rosterPin});
 const second=make({...first.record,generation:2,previous:signed277.recordDigest(first),commit:"b".repeat(40)});
 const gate={chain:[first,second],manifest:x.manifest,pins,forbidden,rosterPin,terminalPin:signed277.recordDigest(second),expectedGeneration:2,expectedCommit:second.record.commit};
 function verify(g=gate){return signed277.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);}
 function audit(g=gate,a=x.args){return signed277.auditSignedRuntime(a,g);}
 return {x,keys,pins,first,second,gate,make,verify,audit};
}
const registry278=require("../security/v278-durable-dual-ledger-runtime-generation-registry");
function fixture278(t){
 const x=fixture277(t),pin=x.gate.rosterPin,g=signed277.genesis(pin),file=path.join(path.dirname(x.x.args[0]),"runtime278.sqlite"),db=new registry278.RuntimeGenerationRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const first={...x.gate,chain:[x.first],terminalPin:signed277.recordDigest(x.first),expectedGeneration:1,expectedCommit:x.first.record.commit};
 function register(){db.register(first,g,0);return db.register(x.gate,first.terminalPin,1);}
 function audit(gate=x.gate,head=gate.terminalPin,n=gate.expectedGeneration){return registry278.auditRegistry(file,pin,head,n,gate);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,pin,g,file,db,first,register,audit,mutate};
}
const lease279=require("../security/v279-dual-ledger-runtime-execution-lease");
function fixture279(t){
 const x=fixture278(t);x.register();
 const head=x.x.gate.terminalPin;
 function run(args=x.x.x.args,ttl=30000){return lease279.auditWithLease(x.file,x.pin,head,2,x.x.gate,args,ttl);}
 function audit(){return lease279.auditLeases(x.file,x.pin,head,2);}
 function third(){const c=x.x.make({...x.x.second.record,generation:3,previous:head,commit:"c".repeat(40)});return {...x.x.gate,chain:[...x.x.gate.chain,c],terminalPin:signed277.recordDigest(c),expectedGeneration:3,expectedCommit:c.record.commit};}
 return {x,head,run,audit,third};
}
const ledger280=require("../security/v280-dual-ledger-runtime-lease-ledger");
function fixture280(t){
 const x=fixture279(t),file=x.x.file,pin=x.x.pin;
 function head(){const d=new DatabaseSync(file,{readOnly:true});try{return d.prepare("SELECT digest,sequence FROM v280_head").get();}finally{d.close();}}
 function audit(h=head()){return ledger280.audit(file,pin,h.digest,h.sequence);}
 function pending(){x.run();x.x.mutate("CREATE TRIGGER reject_final BEFORE UPDATE ON v279_leases BEGIN SELECT RAISE(ABORT,'synthetic final failure'); END;");assert.throws(()=>x.run(),/synthetic final failure/);}
 function proposal(){const d=new DatabaseSync(file,{readOnly:true});let s;try{s=d.prepare("SELECT * FROM v279_leases WHERE state='PENDING'").get();}finally{d.close();}
 const h=head(),keys=["lease-review1","lease-review2"].map(id=>({id,...generateKeyPairSync("ed25519")})),pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],reviewerPin=ledger280.reviewerDigest(pins,forbidden);
 const record={action:"PROPOSE_ABANDON_PENDING_LEASE",binding:s.binding,generation:s.generation,leaseCount:h.sequence,leaseHead:h.digest,nonce:s.nonce,reviewerPin,roster:pin,runtimeHead:s.head};
 const p={record,signatures:keys.map(k=>({reviewerId:k.id,signature:sign(null,ledger280.recoveryPayload(record),k.privateKey).toString("base64")}))};
 function verify(){return ledger280.verifyRecovery(file,pin,h.digest,h.sequence,p,pins,forbidden,reviewerPin);}
 return {p,pins,forbidden,reviewerPin,verify};}
 return {x,file,pin,head,audit,pending,proposal};
}
const registry281=require("../security/v281-durable-dual-ledger-recovery-proposal-registry");
function fixture281(t){
 const x=fixture280(t);x.pending();const p=x.proposal(),h=x.head(),pin=x.pin,reviewerPin=p.reviewerPin,g=registry281.genesis(pin,reviewerPin),file=path.join(path.dirname(x.file),"proposal281.sqlite"),db=new registry281.RecoveryProposalRegistry(file,pin,reviewerPin);db.bootstrap(g);t.after(()=>db.close());
 const runtimePins=x.x.x.x.gate.pins,keys=["proposal-checkpoint1","proposal-checkpoint2"].map(id=>({id,...generateKeyPairSync("ed25519")})),signers=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),signerPin=registry281.checkpointRoster(signers,p.pins,runtimePins,p.forbidden);
 function register(head=g,count=0){return db.register(x.file,h.digest,h.sequence,p.p,p.pins,p.forbidden,head,count);}
 function make(head,count,changes={}){const record={leaseCount:h.sequence,leaseHead:h.digest,proposalCount:count,proposalHead:head,reviewerPin,runtimeRoster:pin,signerPin,...changes};return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,registry281.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 function audit(cp){return registry281.auditAttested(file,x.file,pin,reviewerPin,p.pins,p.forbidden,runtimePins,signers,signerPin,cp);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,h,pin,reviewerPin,g,file,db,runtimePins,signers,signerPin,register,make,audit,mutate,keys};
}
const history282=require("../security/v282-historical-dual-ledger-recovery-proposal-replay");
function fixture282(t){
 const x=fixture281(t),r=x.register(),latest=x.make(r.digest,1),gate=x.x.x.x.x.gate;
 function make(record){return {record,signatures:x.keys.map(k=>({signerId:k.id,signature:sign(null,history282.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:history282.genesis(x.pin,x.reviewerPin,x.signerPin),checkpoint:{...latest.record,leaseCount:0,leaseHead:ledger280.genesis(x.pin),proposalCount:0,proposalHead:x.g}});
 const second=make({sequence:2,previous:history282.checkpointDigest(first),checkpoint:latest.record});
 function tip(c){return history282.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),cp=latest){return history282.auditHistory(x.file,x.x.file,x.pin,x.reviewerPin,x.p.pins,x.p.forbidden,gate,x.signers,x.signerPin,c,end,cp);}
 return {x,r,latest,gate,first,second,make,tip,audit};
}
const quarantine283=require("../security/v283-constitutional-dual-ledger-conflict-quarantine");
function fixture283(t){
 const x=fixture282(t),q=x.x,p={pin:q.pin,reviewerPin:q.reviewerPin,signerPin:q.signerPin,runtimePins:x.gate.pins,runtimeForbidden:x.gate.forbidden,reviewers:q.p.pins,forbidden:q.p.forbidden,signers:q.signers},pin=quarantine283.policy(p),g=quarantine283.genesis(pin),file=path.join(path.dirname(q.file),"quarantine283.sqlite"),db=new quarantine283.RecoveryQuarantineRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,checkpoint:{...x.second.record.checkpoint,leaseHead:"f".repeat(64)}})];
 function register(head=g,count=0,a=left,b=right){return db.register(p,a,b,x.tip(a),x.tip(b),head,count);}
 function audit(head=g,count=0){return quarantine283.audit(file,p,pin,head,count);}
 function gate(head=g,count=0){return quarantine283.auditUnconflictedHistory(file,p,pin,head,count,q.file,q.x.file,q.pin,q.reviewerPin,q.p.pins,q.p.forbidden,x.gate,q.signers,q.signerPin,left,x.tip(left),x.latest);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,g,file,db,left,right,register,audit,gate,mutate};
}
const attest284=require("../security/v284-independent-constitutional-quarantine-attestation");
function fixture284(t){
 const x=fixture283(t),r=x.register(),keys=["constitutional-attestor284-1","constitutional-attestor284-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest284.roster(x.p,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest284.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest284.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest284.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function tip(c){return attest284.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=r.digest,count=1){return attest284.auditAttested(x.file,x.p,x.pin,head,count,pins,pin,c,end);}
 return {x,r,keys,pins,pin,first,second,make,tip,audit};
}
const custody285=require("../security/v285-independent-constitutional-archive-custody");
function fixture285(t){
 const x=fixture284(t),keys=["constitutional-custodian285-1","constitutional-custodian285-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody285.roster(x.x.p,x.pins,x.pin,pins);
 const chain=[x.first,x.second],tip=x.tip(chain),g=custody285.genesis(x.x.pin,x.pin,pin);
 const files=chain.map((_,i)=>path.join(path.dirname(x.x.file),"dual-archive-"+i+".sqlite"));
 const empty=new quarantine283.RecoveryQuarantineRegistry(files[0],x.x.pin);empty.bootstrap(x.x.g);empty.close();
 const full=new quarantine283.RecoveryQuarantineRegistry(files[1],x.x.pin);full.bootstrap(x.x.g);full.register(x.x.p,x.x.left,x.x.right,x.x.x.tip(x.x.left),x.x.x.tip(x.x.right),x.x.g,0);full.close();
 const buffers=files.map(f=>{const d=new DatabaseSync(f);try{d.exec("PRAGMA journal_mode=DELETE");}finally{d.close();}return fs.readFileSync(f);});
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody285.payload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:x.x.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest284.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody285.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous,cpTip=tip,roster=pin){return custody285.verifyCustody(x.x.p,x.pins,x.pin,chain,cpTip,pins,roster,rs,as,end);}
 return {x,keys,pins,pin,chain,tip,g,artifacts,receipts,previous,make,verify,files,buffers};
}

const challenge286=require("../security/v286-constitutional-archive-challenge");
function fixture286(t){
 const x=fixture285(t);
 function open(seq=2,ttl=30000){return challenge286.createChallenge(x.x.x.p,x.x.pins,x.x.pin,x.chain,x.tip,x.pins,x.pin,x.receipts,x.artifacts,x.previous,seq,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge286.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from(x.buffers[s.challenge.artifactSequence-1])}));}
 return {x,open,responses};
}
const registry287=require("../security/v287-durable-constitutional-archive-challenge-registry");
function fixture287(t){
 const x=fixture286(t),z=x.x,p=z.x.x.p,pin=quarantine283.policy(p),file=path.join(path.dirname(z.x.x.file),"challenge287.sqlite"),db=new registry287.DurableRecoveryChallengeRegistry(file,pin);db.bootstrap(registry287.genesis(pin));t.after(()=>db.close());
 function open(seq=2,ttl=30000){return db.issue(p,z.x.pins,z.x.pin,z.chain,z.tip,z.pins,z.pin,z.receipts,z.artifacts,z.previous,seq,ttl);}
 function audit(h=db.head()){return registry287.audit(file,pin,h.digest,h.count);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,file,db,open,audit,mutate};
}
const evidence288=require("../security/v288-historical-constitutional-challenge-response-evidence");
function fixture288(t){
 const x=fixture287(t),z=x.x.x,b={p:x.p,attestors:z.x.pins,attestorPin:z.x.pin,chain:z.chain,checkpointTip:z.tip,custodians:z.pins,custodianPin:z.pin,receipts:z.receipts,artifacts:z.artifacts,receiptTip:z.previous};
 function audit(bs=[b],h=x.db.head(),callback){return evidence288.auditResponses(x.file,x.pin,h.digest,h.count,bs,callback);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v287_events ORDER BY sequence").all();let previous=registry287.genesis(x.pin);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry287.DOMAIN,"EVENT",r.sequence,previous,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v287_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(previous,r.evidence,digest,r.sequence);previous=digest;}d.prepare("UPDATE v287_head SET digest=?").run(previous);}finally{d.close();}}
 return {x,b,audit,rewrite};
}
const attest289=require("../security/v289-independent-constitutional-challenge-attestation");
function fixture289(t){
 const x=fixture288(t),s=x.x.open();s.complete(x.x.x.responses(s));
 const keys=["constitutional-witness289-1","constitutional-witness289-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),policy=x.x.pin,pin=attest289.roster(x.x.p,[x.b],pins),h=x.x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest289.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest289.genesis(policy,pin),policy,witnessPin:pin,eventCount:0,eventHead:registry287.genesis(policy)});
 const second=make({...first.record,sequence:2,previous:attest289.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest289.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=h.digest,count=h.count){return attest289.auditAttested(x.x.file,x.x.p,policy,head,count,[x.b],pins,pin,c,end);}
 function compare(a,b){return attest289.compare(x.x.p,[x.b],pins,pin,a,b,tip(a),tip(b));}
 return {x,keys,pins,policy,pin,h,first,second,make,tip,audit,compare};
}
const replay290=require("../security/v290-historical-constitutional-archive-replay");
function fixture290(t){
 const x=fixture289(t),z=x.x.x.x.x,archives=z.files.map((filename,i)=>({filename,checkpointTip:attest284.checkpointDigest(z.chain[i])}));
 function audit(as=archives,bs=[x.x.b]){return replay290.auditArchives(x.x.x.file,x.x.x.p,x.policy,x.h.digest,x.h.count,bs,x.pins,x.pin,[x.first,x.second],x.tip([x.second]),as);}
 return {x,z,archives,audit};
}
const runtime291=require("../security/v291-verified-constitutional-archive-runtime");
const provenance291=require("../security/v291-constitutional-runtime-provenance");
function fixture291(t){
 const x=fixture290(t),q=x.x;
 const args=[q.x.x.file,q.x.x.p,q.policy,q.h.digest,q.h.count,[q.x.b],q.pins,q.pin,[q.first,q.second],q.tip([q.second]),x.archives];
 const root=fs.realpathSync(path.join(__dirname,"../security")),manifest=provenance291.measureCandidate(root),pin=provenance291.manifestDigest(manifest);
 function audit(a=args,m=manifest,p=pin,ttl=30000){return runtime291.auditVerified(a,m,p,ttl);}
 return {x,args,root,manifest,pin,audit};
}
const signed292=require("../security/v292-signed-constitutional-runtime-manifest");
function fixture292(t){
 const x=fixture291(t),keys=["constitutional-runtime292-1","constitutional-runtime292-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],rosterPin=signed292.rosterDigest(pins,forbidden);
 function make(record){return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,signed292.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({generation:1,previous:signed292.genesis(rosterPin),commit:"a".repeat(40),manifestDigest:x.pin,rosterDigest:rosterPin});
 const second=make({...first.record,generation:2,previous:signed292.recordDigest(first),commit:"b".repeat(40)});
 const gate={chain:[first,second],manifest:x.manifest,pins,forbidden,rosterPin,terminalPin:signed292.recordDigest(second),expectedGeneration:2,expectedCommit:second.record.commit};
 function verify(g=gate){return signed292.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);}
 function audit(g=gate,a=x.args){return signed292.auditSignedRuntime(a,g);}
 return {x,keys,pins,first,second,gate,make,verify,audit};
}
const registry293=require("../security/v293-durable-constitutional-runtime-generation-registry");
function fixture293(t){
 const x=fixture292(t),pin=x.gate.rosterPin,g=signed292.genesis(pin),file=path.join(path.dirname(x.x.args[0]),"runtime293.sqlite"),db=new registry293.RuntimeGenerationRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const first={...x.gate,chain:[x.first],terminalPin:signed292.recordDigest(x.first),expectedGeneration:1,expectedCommit:x.first.record.commit};
 function register(){db.register(first,g,0);return db.register(x.gate,first.terminalPin,1);}
 function audit(gate=x.gate,head=gate.terminalPin,n=gate.expectedGeneration){return registry293.auditRegistry(file,pin,head,n,gate);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,pin,g,file,db,first,register,audit,mutate};
}
const lease294=require("../security/v294-constitutional-runtime-execution-lease");
function fixture294(t){
 const x=fixture293(t);x.register();
 const head=x.x.gate.terminalPin;
 function run(args=x.x.x.args,ttl=30000){return lease294.auditWithLease(x.file,x.pin,head,2,x.x.gate,args,ttl);}
 function audit(){return lease294.auditLeases(x.file,x.pin,head,2);}
 function third(){const c=x.x.make({...x.x.second.record,generation:3,previous:head,commit:"c".repeat(40)});return {...x.x.gate,chain:[...x.x.gate.chain,c],terminalPin:signed292.recordDigest(c),expectedGeneration:3,expectedCommit:c.record.commit};}
 return {x,head,run,audit,third};
}
const ledger295=require("../security/v295-constitutional-runtime-lease-ledger");
function fixture295(t){
 const x=fixture294(t),file=x.x.file,pin=x.x.pin;
 function head(){const d=new DatabaseSync(file,{readOnly:true});try{return d.prepare("SELECT digest,sequence FROM v295_head").get();}finally{d.close();}}
 function audit(h=head()){return ledger295.audit(file,pin,h.digest,h.sequence);}
 function pending(){x.run();x.x.mutate("CREATE TRIGGER reject_final BEFORE UPDATE ON v294_leases BEGIN SELECT RAISE(ABORT,'synthetic final failure'); END;");assert.throws(()=>x.run(),/synthetic final failure/);}
 function proposal(){const d=new DatabaseSync(file,{readOnly:true});let s;try{s=d.prepare("SELECT * FROM v294_leases WHERE state='PENDING'").get();}finally{d.close();}
 const h=head(),keys=["lease-review1","lease-review2"].map(id=>({id,...generateKeyPairSync("ed25519")})),pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),forbidden=[],reviewerPin=ledger295.reviewerDigest(pins,forbidden);
 const record={action:"PROPOSE_ABANDON_PENDING_LEASE",binding:s.binding,generation:s.generation,leaseCount:h.sequence,leaseHead:h.digest,nonce:s.nonce,reviewerPin,roster:pin,runtimeHead:s.head};
 const p={record,signatures:keys.map(k=>({reviewerId:k.id,signature:sign(null,ledger295.recoveryPayload(record),k.privateKey).toString("base64")}))};
 function verify(){return ledger295.verifyRecovery(file,pin,h.digest,h.sequence,p,pins,forbidden,reviewerPin);}
 return {p,pins,forbidden,reviewerPin,verify};}
 return {x,file,pin,head,audit,pending,proposal};
}
const registry296=require("../security/v296-durable-constitutional-recovery-proposal-registry");
function fixture296(t){
 const x=fixture295(t);x.pending();const p=x.proposal(),h=x.head(),pin=x.pin,reviewerPin=p.reviewerPin,g=registry296.genesis(pin,reviewerPin),file=path.join(path.dirname(x.file),"proposal296.sqlite"),db=new registry296.RecoveryProposalRegistry(file,pin,reviewerPin);db.bootstrap(g);t.after(()=>db.close());
 const runtimePins=x.x.x.x.gate.pins,keys=["constitutional-proposal296-1","constitutional-proposal296-2"].map(id=>({id,...generateKeyPairSync("ed25519")})),signers=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),signerPin=registry296.checkpointRoster(signers,p.pins,runtimePins,p.forbidden);
 function register(head=g,count=0){return db.register(x.file,h.digest,h.sequence,p.p,p.pins,p.forbidden,head,count);}
 function make(head,count,changes={}){const record={leaseCount:h.sequence,leaseHead:h.digest,proposalCount:count,proposalHead:head,reviewerPin,runtimeRoster:pin,signerPin,...changes};return {record,signatures:keys.map(k=>({signerId:k.id,signature:sign(null,registry296.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 function audit(cp){return registry296.auditAttested(file,x.file,pin,reviewerPin,p.pins,p.forbidden,runtimePins,signers,signerPin,cp);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,h,pin,reviewerPin,g,file,db,runtimePins,signers,signerPin,register,make,audit,mutate,keys};
}
const history297=require("../security/v297-historical-constitutional-recovery-proposal-replay");
function fixture297(t){
 const x=fixture296(t),r=x.register(),latest=x.make(r.digest,1),gate=x.x.x.x.x.gate;
 function make(record){return {record,signatures:x.keys.map(k=>({signerId:k.id,signature:sign(null,history297.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:history297.genesis(x.pin,x.reviewerPin,x.signerPin),checkpoint:{...latest.record,leaseCount:0,leaseHead:ledger295.genesis(x.pin),proposalCount:0,proposalHead:x.g}});
 const second=make({sequence:2,previous:history297.checkpointDigest(first),checkpoint:latest.record});
 function tip(c){return history297.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),cp=latest){return history297.auditHistory(x.file,x.x.file,x.pin,x.reviewerPin,x.p.pins,x.p.forbidden,gate,x.signers,x.signerPin,c,end,cp);}
 return {x,r,latest,gate,first,second,make,tip,audit};
}
const quarantine298=require("../security/v298-constitutional-recovery-conflict-quarantine");
function fixture298(t){
 const x=fixture297(t),q=x.x,p={pin:q.pin,reviewerPin:q.reviewerPin,signerPin:q.signerPin,runtimePins:x.gate.pins,runtimeForbidden:x.gate.forbidden,reviewers:q.p.pins,forbidden:q.p.forbidden,signers:q.signers},pin=quarantine298.policy(p),g=quarantine298.genesis(pin),file=path.join(path.dirname(q.file),"quarantine298.sqlite"),db=new quarantine298.RecoveryQuarantineRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,checkpoint:{...x.second.record.checkpoint,leaseHead:"f".repeat(64)}})];
 function register(head=g,count=0,a=left,b=right){return db.register(p,a,b,x.tip(a),x.tip(b),head,count);}
 function audit(head=g,count=0){return quarantine298.audit(file,p,pin,head,count);}
 function gate(head=g,count=0){return quarantine298.auditUnconflictedHistory(file,p,pin,head,count,q.file,q.x.file,q.pin,q.reviewerPin,q.p.pins,q.p.forbidden,x.gate,q.signers,q.signerPin,left,x.tip(left),x.latest);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,g,file,db,left,right,register,audit,gate,mutate};
}
const attest299=require("../security/v299-independent-constitutional-recovery-quarantine-attestation");
function fixture299(t){
 const x=fixture298(t),r=x.register(),keys=["constitutional-attestor299-1","constitutional-attestor299-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest299.roster(x.p,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest299.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest299.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest299.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function tip(c){return attest299.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=r.digest,count=1){return attest299.auditAttested(x.file,x.p,x.pin,head,count,pins,pin,c,end);}
 return {x,r,keys,pins,pin,first,second,make,tip,audit};
}
const custody300=require("../security/v300-independent-constitutional-recovery-archive-custody");
function fixture300(t){
 const x=fixture299(t),keys=["constitutional-custodian300-1","constitutional-custodian300-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody300.roster(x.x.p,x.pins,x.pin,pins);
 const chain=[x.first,x.second],tip=x.tip(chain),g=custody300.genesis(x.x.pin,x.pin,pin);
 const files=chain.map((_,i)=>path.join(path.dirname(x.x.file),"dual-archive-"+i+".sqlite"));
 const empty=new quarantine298.RecoveryQuarantineRegistry(files[0],x.x.pin);empty.bootstrap(x.x.g);empty.close();
 const full=new quarantine298.RecoveryQuarantineRegistry(files[1],x.x.pin);full.bootstrap(x.x.g);full.register(x.x.p,x.x.left,x.x.right,x.x.x.tip(x.x.left),x.x.x.tip(x.x.right),x.x.g,0);full.close();
 const buffers=files.map(f=>{const d=new DatabaseSync(f);try{d.exec("PRAGMA journal_mode=DELETE");}finally{d.close();}return fs.readFileSync(f);});
 const artifacts=buffers.map(b=>({digest:createHash("sha256").update(b).digest("hex"),bytes:b.length}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody300.payload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:x.x.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest299.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody300.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous,cpTip=tip,roster=pin){return custody300.verifyCustody(x.x.p,x.pins,x.pin,chain,cpTip,pins,roster,rs,as,end);}
 return {x,keys,pins,pin,chain,tip,g,artifacts,receipts,previous,make,verify,files,buffers};
}

const challenge301=require("../security/v301-constitutional-recovery-archive-challenge");
function fixture301(t){
 const x=fixture300(t);
 function open(seq=2,ttl=30000){return challenge301.createChallenge(x.x.x.p,x.x.pins,x.x.pin,x.chain,x.tip,x.pins,x.pin,x.receipts,x.artifacts,x.previous,seq,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge301.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from(x.buffers[s.challenge.artifactSequence-1])}));}
 return {x,open,responses};
}
const registry302=require("../security/v302-durable-constitutional-recovery-archive-challenge-registry");
function fixture302(t){
 const x=fixture301(t),z=x.x,p=z.x.x.p,pin=quarantine298.policy(p),file=path.join(path.dirname(z.x.x.file),"challenge302.sqlite"),db=new registry302.DurableRecoveryChallengeRegistry(file,pin);db.bootstrap(registry302.genesis(pin));t.after(()=>db.close());
 function open(seq=2,ttl=30000){return db.issue(p,z.x.pins,z.x.pin,z.chain,z.tip,z.pins,z.pin,z.receipts,z.artifacts,z.previous,seq,ttl);}
 function audit(h=db.head()){return registry302.audit(file,pin,h.digest,h.count);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {x,p,pin,file,db,open,audit,mutate};
}
const evidence303=require("../security/v303-historical-constitutional-recovery-challenge-response-evidence");
function fixture303(t){
 const x=fixture302(t),z=x.x.x,b={p:x.p,attestors:z.x.pins,attestorPin:z.x.pin,chain:z.chain,checkpointTip:z.tip,custodians:z.pins,custodianPin:z.pin,receipts:z.receipts,artifacts:z.artifacts,receiptTip:z.previous};
 function audit(bs=[b],h=x.db.head(),callback){return evidence303.auditResponses(x.file,x.pin,h.digest,h.count,bs,callback);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v302_events ORDER BY sequence").all();let previous=registry302.genesis(x.pin);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry302.DOMAIN,"EVENT",r.sequence,previous,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v302_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(previous,r.evidence,digest,r.sequence);previous=digest;}d.prepare("UPDATE v302_head SET digest=?").run(previous);}finally{d.close();}}
 return {x,b,audit,rewrite};
}
const attest304=require("../security/v304-independent-constitutional-recovery-challenge-attestation");
function fixture304(t){
 const x=fixture303(t),s=x.x.open();s.complete(x.x.x.responses(s));
 const keys=["constitutional-witness304-1","constitutional-witness304-2"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),policy=x.x.pin,pin=attest304.roster(x.x.p,[x.b],pins),h=x.x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest304.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest304.genesis(policy,pin),policy,witnessPin:pin,eventCount:0,eventHead:registry302.genesis(policy)});
 const second=make({...first.record,sequence:2,previous:attest304.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest304.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c),head=h.digest,count=h.count){return attest304.auditAttested(x.x.file,x.x.p,policy,head,count,[x.b],pins,pin,c,end);}
 function compare(a,b){return attest304.compare(x.x.p,[x.b],pins,pin,a,b,tip(a),tip(b));}
 return {x,keys,pins,policy,pin,h,first,second,make,tip,audit,compare};
}
const replay305=require("../security/v305-historical-constitutional-recovery-archive-replay");
function fixture305(t){
 const x=fixture304(t),z=x.x.x.x.x,archives=z.files.map((filename,i)=>({filename,checkpointTip:attest299.checkpointDigest(z.chain[i])}));
 function audit(as=archives,bs=[x.x.b]){return replay305.auditArchives(x.x.x.file,x.x.x.p,x.policy,x.h.digest,x.h.count,bs,x.pins,x.pin,[x.first,x.second],x.tip([x.second]),as);}
 return {x,z,archives,audit};
}
const runtime306=require("../security/v306-verified-constitutional-recovery-archive-runtime");
const provenance306=require("../security/v306-constitutional-recovery-runtime-provenance");
function fixture306(t){
 const x=fixture305(t),q=x.x;
 const args=[q.x.x.file,q.x.x.p,q.policy,q.h.digest,q.h.count,[q.x.b],q.pins,q.pin,[q.first,q.second],q.tip([q.second]),x.archives];
 const root=fs.realpathSync(path.join(__dirname,"../security")),manifest=provenance306.measureCandidate(root),pin=provenance306.manifestDigest(manifest);
 function audit(a=args,m=manifest,p=pin,ttl=30000){return runtime306.auditVerified(a,m,p,ttl);}
 return {x,args,root,manifest,pin,audit};
}
test("verified dual ledger archive worker replays real archives",t=>{const x=fixture306(t),v=x.audit();assert.equal(v.archivesChecked,2);assert.equal(v.historicalArtifactBytesReverified,true);assert.equal(v.runtimeFilesChecked,provenance306.FILES.length);assert.equal(v.osSandboxVerified,false);assert.equal(v.nodeExecutableProvenanceVerified,false);assert.equal(v.authorization,"DENY");});
test("wrong external runtime manifest anchor rejected",t=>{const x=fixture306(t);assert.throws(()=>x.audit(undefined,undefined,"0".repeat(64)),/manifest anchor mismatch/);});
test("missing runtime dependency rejected",t=>{const x=fixture306(t),m=x.manifest.slice(1);assert.throws(()=>x.audit(undefined,m,provenance306.manifestDigest(m)),/invalid runtime manifest/);});
test("changed transitive digest rejected",t=>{const x=fixture306(t),m=structuredClone(x.manifest);m[0][2]="0".repeat(64);assert.throws(()=>x.audit(undefined,m,provenance306.manifestDigest(m)),/runtime file digest mismatch/);});
test("archive tampering rejected by child",t=>{const x=fixture306(t),f=x.x.archives[1].filename,b=fs.readFileSync(f);b[b.length-1]^=1;fs.writeFileSync(f,b);assert.throws(()=>x.audit(),/verified audit process failed/);});
test("missing archive rejected by child",t=>{const x=fixture306(t),a=[...x.args];a[10]=a[10].slice(1);assert.throws(()=>x.audit(a),/verified audit process failed/);});
test("invalid execution timeout rejected",t=>{const x=fixture306(t);assert.throws(()=>x.audit(undefined,undefined,undefined,60001),/invalid runtime request/);});
test("child deadline fails closed",t=>{const x=fixture306(t);assert.throws(()=>x.audit(undefined,undefined,undefined,1),/verified audit process failed/);});
test("runtime staging contains exact dependency inventory",t=>{const x=fixture306(t);provenance306.withVerifiedRuntime(x.root,x.manifest,x.pin,worker=>{assert.deepEqual(fs.readdirSync(path.dirname(worker)).sort(),[...provenance306.FILES,"package.json"].sort());return true;});});
test("staged runtime modification rejected",t=>{const x=fixture306(t);assert.throws(()=>provenance306.withVerifiedRuntime(x.root,x.manifest,x.pin,worker=>{fs.chmodSync(worker,0o600);fs.appendFileSync(worker,"\n");return true;}),/staged runtime changed/);});

test("runtime manifest order is mandatory",t=>{const x=fixture306(t),m=[...x.manifest].reverse();assert.throws(()=>x.audit(undefined,m,provenance306.manifestDigest(m)),/invalid runtime manifest entry/);});
test("unexpected staged component rejected",t=>{const x=fixture306(t);assert.throws(()=>provenance306.withVerifiedRuntime(x.root,x.manifest,x.pin,worker=>{fs.writeFileSync(path.join(path.dirname(worker),"unexpected.js"),"");return true;}),/unexpected staged runtime file/);});

test("verified worker does not claim atomic multi archive snapshot",t=>{const x=fixture306(t),v=x.audit();assert.equal(v.atomicCrossArchiveSnapshot,false);assert.equal(v.externalRuntimeAnchorAuthenticated,false);assert.equal(v.releaseAllowed,false);});
