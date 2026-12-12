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
 const artifacts=chain.map((_,i)=>({digest:createHash("sha256").update("archive-"+i).digest("hex"),bytes:9}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody255.payload(record),k.privateKey).toString("base64")}))};}
 const receipts=[];let previous=g;
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:x.x.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest254.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody255.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous,cpTip=tip,roster=pin){return custody255.verifyCustody(x.x.p,x.pins,x.pin,chain,cpTip,pins,roster,rs,as,end);}
 return {x,keys,pins,pin,chain,tip,g,artifacts,receipts,previous,make,verify};
}

const challenge256=require("../security/v256-recovery-quarantine-archive-challenge");
function fixture256(t){
 const x=fixture255(t);
 function open(seq=2,ttl=30000){return challenge256.createChallenge(x.x.x.p,x.x.pins,x.x.pin,x.chain,x.tip,x.pins,x.pin,x.receipts,x.artifacts,x.previous,seq,ttl);}
 function responses(s){return x.keys.map(k=>({custodianId:k.id,signature:sign(null,challenge256.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from("archive-"+(s.challenge.artifactSequence-1))}));}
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
test("independent checkpoints verify historical responses and prefixes",t=>{const x=fixture259(t),v=x.audit();assert.equal(v.checkpointsChecked,2);assert.equal(v.witnessSignaturesChecked,4);assert.equal(v.historicalResponseSignaturesChecked,2);assert.equal(v.historicalPrefixesReverified,true);assert.equal(v.authorization,"DENY");});
test("forged witness signature denied",t=>{const x=fixture259(t);x.second.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.audit(),/witness signature mismatch/);});
test("missing witness signature denied",t=>{const x=fixture259(t);x.second.signatures.pop();assert.throws(()=>x.audit(),/two witness signatures/);});
test("duplicate witness denied",t=>{const x=fixture259(t);x.second.signatures[1]=x.second.signatures[0];assert.throws(()=>x.audit(),/invalid witness signature/);});
test("incorrect predecessor denied",t=>{const x=fixture259(t),b=x.make({...x.second.record,previous:"0".repeat(64)});assert.throws(()=>x.audit([x.first,b]),/checkpoint continuity mismatch/);});
test("incorrect historical prefix denied despite valid signatures",t=>{const x=fixture259(t),a=x.make({...x.first.record,eventCount:1,eventHead:"f".repeat(64)}),b=x.make({...x.second.record,previous:x.tip([a])});assert.throws(()=>x.audit([a,b]),/historical ledger prefix mismatch/);});
test("checkpoint rollback denied",t=>{const x=fixture259(t),b=x.make({...x.first.record,sequence:3,previous:x.tip([x.second])});assert.throws(()=>x.audit([x.first,x.second,b]),/checkpoint rollback or conflict/);});
test("stale signed terminal denied",t=>{const x=fixture259(t);assert.throws(()=>x.audit(undefined,x.tip([x.first])),/checkpoint terminal mismatch/);});
test("custodian key reuse denied",t=>{const x=fixture259(t);assert.throws(()=>attest259.roster(x.x.x.p,[x.x.b],[{...x.x.b.custodians[0],id:"other"},x.pins[1]]),/non-independent/);});
test("conflicting signed checkpoints detected deterministically",t=>{const x=fixture259(t),a=[x.first,x.second],b=[x.first,x.make({...x.second.record,eventHead:"f".repeat(64)})],v=x.compare(a,b);assert.equal(v.verdict,"CHALLENGE_LEDGER_SPLIT_VIEW");assert.equal(v.sequence,2);assert.equal(v.incidentId,x.compare(b,a).incidentId);});
test("compatible prefix not classified as conflict",t=>{const x=fixture259(t);assert.equal(x.compare([x.first],[x.first,x.second]).verdict,"PREFIX_COMPATIBLE_ONLY");});
test("terminal ledger binding mismatch denied",t=>{const x=fixture259(t);assert.throws(()=>x.audit(undefined,undefined,"0".repeat(64)),/terminal ledger binding mismatch/);});
test("stale checkpoint cannot hide new challenge",t=>{const x=fixture259(t);x.x.x.open();assert.throws(()=>x.audit(),/external challenge head mismatch/);});


test("split view comparison rejects forged conflicting branch",t=>{const x=fixture259(t),b=x.make({...x.second.record,eventHead:"f".repeat(64)});b.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.compare([x.first,x.second],[x.first,b]),/witness signature mismatch/);});
test("signature reordering is not a split view",t=>{const x=fixture259(t),b=structuredClone(x.second);b.signatures.reverse();assert.equal(x.tip([b]),x.tip([x.second]));const v=x.compare([x.first,x.second],[x.first,b]);assert.equal(v.verdict,"PREFIX_COMPATIBLE_ONLY");assert.equal(v.incidentId,null);});
test("split view comparison denies substituted terminal pin",t=>{const x=fixture259(t),a=[x.first,x.second];assert.throws(()=>attest259.compare(x.x.x.p,[x.x.b],x.pins,x.pin,a,a,x.tip(a),"0".repeat(64)),/checkpoint terminal mismatch/);});
test("signed checkpoint with equal count and changed head denied",t=>{const x=fixture259(t),b=x.make({...x.second.record,sequence:3,previous:x.tip([x.second]),eventHead:"f".repeat(64)});assert.throws(()=>x.audit([x.first,x.second,b]),/checkpoint rollback or conflict/);});


const quarantine260=require("../security/v260-challenge-ledger-split-view-quarantine");
function fixture260(t){
 const x=fixture259(t),p=x.x.x.p,bs=[x.x.b],pin=quarantine260.policy(p,bs,x.pins,x.pin),g=quarantine260.genesis(pin),file=path.join(path.dirname(x.x.x.file),"challenge260.sqlite"),db=new quarantine260.ChallengeLedgerQuarantineRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,eventHead:"f".repeat(64)})];
 function register(head=g,count=0,a=left,b=right){return db.register(p,bs,x.pins,x.pin,a,b,x.tip(a),x.tip(b),head,count);}
 function audit(head=g,count=0){return quarantine260.audit(file,p,bs,x.pins,x.pin,pin,head,count);}
 return {x,p,bs,pin,g,file,db,left,right,register,audit};
}
test("v260 signed conflict persists and is independently replayed",t=>{const x=fixture260(t),r=x.register(),v=x.audit(r.digest,1);assert.equal(r.incidentPersisted,true);assert.equal(v.incidentsChecked,1);assert.equal(v.recoveryBlocked,true);assert.equal(v.authorization,"DENY");});
test("v260 reversed duplicate conflict rejected",t=>{const x=fixture260(t),r=x.register();assert.throws(()=>x.register(r.digest,1,x.right,x.left),/duplicate conflict/);});
test("v260 compatible prefix rejected as incident",t=>{const x=fixture260(t);assert.throws(()=>x.register(x.g,0,[x.x.first],x.left),/no signed checkpoint conflict/);});
test("v260 stale anchor rejected after incident",t=>{const x=fixture260(t);x.register();assert.throws(()=>x.audit(),/external quarantine head mismatch/);});
test("v260 deleted incident detected",t=>{const x=fixture260(t),r=x.register(),d=new DatabaseSync(x.file);try{d.exec("DELETE FROM v260_incidents");}finally{d.close();}assert.throws(()=>x.audit(r.digest,1),/quarantine history incomplete/);});
test("v260 failed insert leaves genesis intact",t=>{const x=fixture260(t),d=new DatabaseSync(x.file);try{d.exec("CREATE TRIGGER reject_incident BEFORE INSERT ON v260_incidents BEGIN SELECT RAISE(ABORT,'synthetic incident failure'); END;");}finally{d.close();}assert.throws(()=>x.register(),/synthetic incident failure/);assert.equal(x.audit().incidentsChecked,0);});


const attest261=require("../security/v261-independent-challenge-quarantine-attestation");
function fixture261(t){
 const x=fixture260(t),r=x.register(),keys=["quarantine261-a","quarantine261-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest261.roster(x.p,x.bs,x.x.pins,x.x.pin,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest261.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest261.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest261.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function audit(chain=[first,second],tip=attest261.checkpointDigest(chain[chain.length-1])){return attest261.auditAttested(x.file,x.p,x.bs,x.x.pins,x.x.pin,x.pin,r.digest,1,pins,pin,chain,tip);}
 return {x,r,pins,pin,first,second,make,audit};
}
test("v261 independent quarantine checkpoints verify incident history",t=>{const x=fixture261(t),v=x.audit();assert.equal(v.checkpointsChecked,2);assert.equal(v.attestorSignaturesChecked,4);assert.equal(v.recoveryBlocked,true);assert.equal(v.authorization,"DENY");});
test("v261 duplicate attestor denied",t=>{const x=fixture261(t);x.second.signatures[1]=x.second.signatures[0];assert.throws(()=>x.audit(),/invalid attestor signature/);});
test("v261 ledger witness key reuse denied",t=>{const x=fixture261(t);assert.throws(()=>attest261.roster(x.x.p,x.x.bs,x.x.x.pins,x.x.x.pin,[{...x.x.x.pins[0],id:"other-attestor"},x.pins[1]]),/non-independent/);});
test("v261 stale signed terminal denied",t=>{const x=fixture261(t);assert.throws(()=>x.audit(undefined,attest261.checkpointDigest(x.first)),/checkpoint terminal mismatch/);});
test("v261 same incident count conflicting head denied",t=>{const x=fixture261(t),b=x.make({...x.second.record,sequence:3,previous:attest261.checkpointDigest(x.second),incidentHead:"f".repeat(64)});assert.throws(()=>x.audit([x.first,x.second,b]),/checkpoint rollback or conflict/);});


const custody262=require("../security/v262-independent-challenge-quarantine-custody");
function fixture262(t){
 const x=fixture261(t),z=x.x,p=z.p,bs=z.bs,ws=z.x.pins,wp=z.x.pin,keys=["challenge-custodian-a","challenge-custodian-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody262.roster(p,bs,ws,wp,x.pins,x.pin,pins),chain=[x.first,x.second],tip=attest261.checkpointDigest(x.second);
 const artifacts=chain.map((_,i)=>({digest:createHash("sha256").update("archive-"+i).digest("hex"),bytes:9}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody262.payload(record),k.privateKey).toString("base64")}))};}
 let previous=custody262.genesis(z.pin,x.pin,pin);const receipts=[];
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy:z.pin,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest261.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody262.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous){return custody262.verifyCustody(p,bs,ws,wp,x.pins,x.pin,chain,tip,pins,pin,rs,as,end);}
 return {x,z,p,bs,ws,wp,pins,pin,receipts,artifacts,make,verify};
}
test("v262 dual signed custody receipts verify without claiming actual retention",t=>{const x=fixture262(t),v=x.verify();assert.equal(v.receiptsChecked,2);assert.equal(v.custodySignaturesChecked,4);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.authorization,"DENY");});
test("v262 missing receipt denied",t=>{const x=fixture262(t);assert.throws(()=>x.verify(x.receipts.slice(1)),/incomplete custody coverage/);});
test("v262 forged signature denied",t=>{const x=fixture262(t);x.receipts[0].signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.verify(),/custody signature mismatch/);});
test("v262 changed artifact digest denied",t=>{const x=fixture262(t);x.artifacts[0].digest="0".repeat(64);assert.throws(()=>x.verify(),/receipt binding mismatch/);});
test("v262 ledger witness key reuse denied",t=>{const x=fixture262(t);assert.throws(()=>custody262.roster(x.p,x.bs,x.ws,x.wp,x.x.pins,x.x.pin,[{...x.ws[0],id:"other-custodian"},x.pins[1]]),/non-independent/);});
test("v262 stale receipt terminal denied",t=>{const x=fixture262(t);assert.throws(()=>x.verify(undefined,undefined,custody262.receiptDigest(x.receipts[0])),/receipt terminal mismatch/);});


const availability263=require("../security/v263-challenge-quarantine-archive-availability");
function fixture263(t){
 const x=fixture262(t),chain=[x.x.first,x.x.second],tip=attest261.checkpointDigest(x.x.second),end=custody262.receiptDigest(x.receipts[x.receipts.length-1]);
 // Generate a dedicated independent roster because the v262 fixture does not export private keys.
 const keys=["availability263-a","availability263-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody262.roster(x.p,x.bs,x.ws,x.wp,x.x.pins,x.x.pin,pins);
 let previous=custody262.genesis(x.z.pin,x.x.pin,pin);
 const receipts=x.receipts.map(old=>{const record={...old.record,previous,custodianPin:pin},r={record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody262.payload(record),k.privateKey).toString("base64")}))};previous=custody262.receiptDigest(r);return r;});
 function open(seq=2,ttl=30000){return availability263.createChallenge(x.p,x.bs,x.ws,x.wp,x.x.pins,x.x.pin,chain,tip,pins,pin,receipts,x.artifacts,previous,seq,ttl);}
 function responses(s){return keys.map(k=>({custodianId:k.id,signature:sign(null,availability263.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from("archive-"+(s.challenge.artifactSequence-1))}));}
 return {open,responses};
}
test("v263 fresh dual archive response verifies actual supplied bytes",t=>{const x=fixture263(t),s=x.open(),v=s.complete(x.responses(s));assert.equal(v.responsesChecked,2);assert.equal(v.responseEvidence.length,2);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.durableConsumptionRecorded,false);assert.equal(v.authorization,"DENY");});
test("v263 same size altered archive denied and challenge consumed",t=>{const x=fixture263(t),s=x.open(),r=x.responses(s);r[0].artifact=Buffer.from("archive-X");assert.throws(()=>s.complete(r),/artifact digest mismatch/);assert.throws(()=>s.complete(x.responses(s)),/already consumed/);});
test("v263 response from another challenge nonce denied",t=>{const x=fixture263(t),a=x.open(),b=x.open();assert.throws(()=>b.complete(x.responses(a)),/response signature mismatch/);});
test("v263 duplicate custodian denied",t=>{const x=fixture263(t),s=x.open(),r=x.responses(s);assert.throws(()=>s.complete([r[0],r[0]]),/duplicate custodian/);});
test("v263 historical archive selection verified",t=>{const x=fixture263(t),s=x.open(1);assert.equal(s.complete(x.responses(s)).artifactSequence,1);});
test("v263 invalid lifetime denied",t=>{const x=fixture263(t);assert.throws(()=>x.open(2,60001),/invalid challenge lifetime/);});


const registry264=require("../security/v264-durable-quarantine-archive-challenge-registry");
function fixture264(t){
 const x=fixture262(t),chain=[x.x.first,x.x.second],tip=attest261.checkpointDigest(x.x.second),keys=["durable264-a","durable264-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody262.roster(x.p,x.bs,x.ws,x.wp,x.x.pins,x.x.pin,pins);
 let previous=custody262.genesis(x.z.pin,x.x.pin,pin);
 const receipts=x.receipts.map(old=>{const record={...old.record,previous,custodianPin:pin},r={record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody262.payload(record),k.privateKey).toString("base64")}))};previous=custody262.receiptDigest(r);return r;});
 const file=path.join(path.dirname(x.z.file),"challenge264.sqlite"),db=new registry264.DurableQuarantineChallengeRegistry(file,x.z.pin);db.bootstrap(registry264.genesis(x.z.pin));t.after(()=>db.close());
 function open(){return db.issue(x.p,x.bs,x.ws,x.wp,x.x.pins,x.x.pin,chain,tip,pins,pin,receipts,x.artifacts,previous,2,30000);}
 function responses(s){return keys.map(k=>({custodianId:k.id,signature:sign(null,availability263.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from("archive-1")}));}
 function audit(h=db.head()){return registry264.audit(file,x.z.pin,h.digest,h.count);}
 const bundle={p:x.p,bundles:x.bs,witnesses:x.ws,witnessPin:x.wp,attestors:x.x.pins,attestorPin:x.x.pin,chain,checkpointTip:tip,custodians:pins,custodianPin:pin,receipts,artifacts:x.artifacts,receiptTip:previous};
 return {file,db,policy:x.z.pin,open,responses,audit,bundle};
}
test("v264 verified challenge persists across reopen",t=>{const x=fixture264(t),s=x.open(),v=s.complete(x.responses(s));assert.equal(v.durableConsumptionRecorded,true);const d=new registry264.DurableQuarantineChallengeRegistry(x.file,x.policy);try{assert.equal(d.status(s.challenge),"VERIFIED");assert.equal(x.audit().eventsChecked,3);}finally{d.close();}});
test("v264 failed challenge permanently consumed",t=>{const x=fixture264(t),s=x.open();assert.throws(()=>s.complete([]),/two custody responses/);assert.equal(x.db.status(s.challenge),"REJECTED");assert.throws(()=>s.complete(x.responses(s)),/consumed/);assert.equal(x.audit().counts.REJECTED,1);});
test("v264 stale external anchor denied",t=>{const x=fixture264(t),h=x.db.head();x.open();assert.throws(()=>x.audit(h),/external challenge head mismatch/);});
test("v264 interrupted terminal transaction retains pending evidence state",t=>{const x=fixture264(t),s=x.open(),d=new DatabaseSync(x.file);try{d.exec("CREATE TRIGGER reject_terminal BEFORE UPDATE ON v264_states WHEN NEW.state='VERIFIED' BEGIN SELECT RAISE(ABORT,'synthetic terminal failure'); END;");}finally{d.close();}assert.throws(()=>s.complete(x.responses(s)),/synthetic terminal failure/);assert.equal(x.audit().counts.PENDING,1);assert.throws(()=>s.complete(x.responses(s)),/consumed/);});
test("v264 verified terminal evidence tampering denied",t=>{const x=fixture264(t),s=x.open();s.complete(x.responses(s));const d=new DatabaseSync(x.file);try{d.exec("UPDATE v264_events SET evidence='null' WHERE state='VERIFIED'");}finally{d.close();}assert.throws(()=>x.audit(),/event digest mismatch/);});

const evidence265=require("../security/v265-historical-quarantine-challenge-response-evidence");
function fixture265(t){
 const x=fixture264(t);
 function audit(bs=[x.bundle],h=x.db.head()){return evidence265.auditResponses(x.file,x.policy,h.digest,h.count,bs);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v264_events ORDER BY sequence").all();let prev=registry264.genesis(x.policy);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry264.DOMAIN,"EVENT",r.sequence,prev,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v264_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(prev,r.evidence,digest,r.sequence);prev=digest;}d.prepare("UPDATE v264_head SET digest=?").run(prev);}finally{d.close();}}
 return {x,audit,rewrite};
}
test("v265 historical response signatures reverified independently",t=>{const x=fixture265(t),s=x.x.open();s.complete(x.x.responses(s));const v=x.audit();assert.equal(v.historicalResponsesReverified,true);assert.equal(v.historicalResponseSignaturesChecked,2);assert.equal(v.historicalArtifactBytesReverified,false);assert.equal(v.historicalDeadlineIndependentlyVerified,false);assert.equal(v.authorization,"DENY");});
test("v265 forged historical response denied even with rehashed ledger",t=>{const x=fixture265(t),s=x.x.open();s.complete(x.x.responses(s));x.rewrite(r=>{if(r.state==="VERIFIED"){const p=JSON.parse(r.evidence);p[0].signature=Buffer.alloc(64).toString("base64");r.evidence=JSON.stringify(p);}});assert.throws(()=>x.audit(),/historical response signature mismatch/);});
test("v265 missing historical custody bundle denied",t=>{const x=fixture265(t);x.x.open();assert.throws(()=>x.audit([]),/bundle missing/);});
test("v265 duplicate historical custody bundle denied",t=>{const x=fixture265(t);assert.throws(()=>x.audit([x.x.bundle,x.x.bundle]),/duplicate custody bundle/);});
test("v265 rejected challenge never contributes verified signatures",t=>{const x=fixture265(t),s=x.x.open();assert.throws(()=>s.complete([]),/two custody responses/);const v=x.audit();assert.equal(v.counts.REJECTED,1);assert.equal(v.historicalVerifiedChallengesChecked,0);assert.equal(v.historicalResponseSignaturesChecked,0);});
test("v265 response replay across challenge nonces denied",t=>{const x=fixture265(t),a=x.x.open(),b=x.x.open();a.complete(x.x.responses(a));b.complete(x.x.responses(b));let first;x.rewrite(r=>{if(r.state==="VERIFIED"){if(first===undefined)first=r.evidence;else r.evidence=first;}});assert.throws(()=>x.audit(),/historical response signature mismatch/);});


const attest266=require("../security/v266-independent-quarantine-challenge-ledger-attestation");
function fixture266(t){
 const x=fixture264(t),s=x.open();s.complete(x.responses(s));
 const keys=["ledger266-a","ledger266-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),p=x.bundle.p,bs=[x.bundle],pin=attest266.roster(p,bs,pins),h=x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest266.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest266.genesis(x.policy,pin),policy:x.policy,witnessPin:pin,eventCount:0,eventHead:registry264.genesis(x.policy)});
 const second=make({...first.record,sequence:2,previous:attest266.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest266.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c)){return attest266.auditAttested(x.file,p,x.policy,h.digest,h.count,bs,pins,pin,c,end);}
 function compare(a,b){return attest266.compare(p,bs,pins,pin,a,b,tip(a),tip(b));}
 return {x,p,bs,pins,pin,first,second,make,audit,compare,tip};
}
test("v266 independent checkpoint witnesses reverify history",t=>{const x=fixture266(t),v=x.audit();assert.equal(v.checkpointsChecked,2);assert.equal(v.witnessSignaturesChecked,4);assert.equal(v.historicalPrefixesReverified,true);assert.equal(v.historicalResponseSignaturesChecked,2);assert.equal(v.authorization,"DENY");});
test("v266 forged witness signature denied",t=>{const x=fixture266(t);x.second.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.audit(),/witness signature mismatch/);});
test("v266 signed conflicting histories identified deterministically",t=>{const x=fixture266(t),a=[x.first,x.second],b=[x.first,x.make({...x.second.record,eventHead:"f".repeat(64)})];const v=x.compare(a,b);assert.equal(v.verdict,"CHALLENGE_LEDGER_SPLIT_VIEW");assert.equal(v.incidentId,x.compare(b,a).incidentId);});
test("v266 old custodian key reuse denied",t=>{const x=fixture266(t);assert.throws(()=>attest266.roster(x.p,x.bs,[{...x.x.bundle.custodians[0],id:"different-witness"},x.pins[1]]),/non-independent/);});
test("v266 stale checkpoint terminal denied",t=>{const x=fixture266(t);assert.throws(()=>x.audit(undefined,x.tip([x.first])),/checkpoint terminal mismatch/);});
test("v266 false historical prefix denied despite valid signatures",t=>{const x=fixture266(t),a=x.make({...x.first.record,eventCount:1,eventHead:"f".repeat(64)}),b=x.make({...x.second.record,previous:x.tip([a])});assert.throws(()=>x.audit([a,b]),/historical ledger prefix mismatch/);});


const conflict267=require("../security/v267-historical-checkpoint-conflict-registry");
function fixture267(t){
 const x=fixture266(t),pin=conflict267.policy(x.p,x.bs,x.pins,x.pin),g=conflict267.genesis(pin),file=path.join(path.dirname(x.x.file),"conflict267.sqlite"),db=new conflict267.HistoricalCheckpointConflictRegistry(file,pin);db.bootstrap(g);t.after(()=>db.close());
 const left=[x.first,x.second],right=[x.first,x.make({...x.second.record,eventHead:"f".repeat(64)})];
 function register(head=g,count=0,a=left,b=right){return db.register(x.p,x.bs,x.pins,x.pin,a,b,x.tip(a),x.tip(b),head,count);}
 function audit(head=g,count=0){return conflict267.audit(file,x.p,x.bs,x.pins,x.pin,pin,head,count);}
 return {x,pin,g,file,db,left,right,register,audit};
}
test("v267 signed historical conflict persists and replays",t=>{const x=fixture267(t),r=x.register(),v=x.audit(r.digest,1);assert.equal(r.incidentPersisted,true);assert.equal(v.incidentsChecked,1);assert.equal(v.recoveryBlocked,true);assert.equal(v.authorization,"DENY");});
test("v267 reversed conflict cannot be registered twice",t=>{const x=fixture267(t),r=x.register();assert.throws(()=>x.register(r.digest,1,x.right,x.left),/duplicate conflict/);});
test("v267 compatible prefix cannot create conflict incident",t=>{const x=fixture267(t);assert.throws(()=>x.register(x.g,0,[x.x.first],x.left),/no signed checkpoint conflict/);});
test("v267 stale external conflict anchor denied",t=>{const x=fixture267(t);x.register();assert.throws(()=>x.audit(),/external quarantine head mismatch/);});
test("v267 deleted historical conflict detected",t=>{const x=fixture267(t),r=x.register(),d=new DatabaseSync(x.file);try{d.exec("DELETE FROM v267_incidents");}finally{d.close();}assert.throws(()=>x.audit(r.digest,1),/quarantine history incomplete/);});
test("v267 failed incident insertion rolls back atomically",t=>{const x=fixture267(t),d=new DatabaseSync(x.file);try{d.exec("CREATE TRIGGER reject_incident BEFORE INSERT ON v267_incidents BEGIN SELECT RAISE(ABORT,'synthetic incident failure'); END;");}finally{d.close();}assert.throws(()=>x.register(),/synthetic incident failure/);assert.equal(x.audit().incidentsChecked,0);});


const attest268=require("../security/v268-independent-historical-conflict-attestation");
function fixture268(t){
 const x=fixture267(t),r=x.register(),p=x.x.p,bs=x.x.bs,ws=x.x.pins,wp=x.x.pin,keys=["conflict268-a","conflict268-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=attest268.roster(p,bs,ws,wp,pins);
 function make(record){return {record,signatures:keys.map(k=>({attestorId:k.id,signature:sign(null,attest268.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest268.genesis(x.pin,pin),policy:x.pin,attestorPin:pin,incidentCount:0,incidentHead:x.g});
 const second=make({...first.record,sequence:2,previous:attest268.checkpointDigest(first),incidentCount:1,incidentHead:r.digest});
 function audit(chain=[first,second],tip=attest268.checkpointDigest(chain[chain.length-1])){return attest268.auditAttested(x.file,p,bs,ws,wp,x.pin,r.digest,1,pins,pin,chain,tip);}
 return {x,p,bs,ws,wp,pins,pin,first,second,make,audit};
}
test("v268 independent conflict attestations verify incident history",t=>{const x=fixture268(t),v=x.audit();assert.equal(v.checkpointsChecked,2);assert.equal(v.attestorSignaturesChecked,4);assert.equal(v.historicalPrefixesReverified,true);assert.equal(v.recoveryBlocked,true);assert.equal(v.authorization,"DENY");});
test("v268 unsigned signature metadata denied",t=>{const x=fixture268(t);x.second.signatures[0].extra=true;assert.throws(()=>x.audit(),/invalid checkpoint record/);});
test("v268 unsigned checkpoint metadata denied",t=>{const x=fixture268(t);x.second.extra=true;assert.throws(()=>x.audit(),/invalid checkpoint record/);});
test("v268 witness key reuse under alternate identity denied",t=>{const x=fixture268(t);assert.throws(()=>attest268.roster(x.p,x.bs,x.ws,x.wp,[{...x.ws[0],id:"alternate-attestor"},x.pins[1]]),/non-independent/);});
test("v268 stale checkpoint terminal denied",t=>{const x=fixture268(t);assert.throws(()=>x.audit(undefined,attest268.checkpointDigest(x.first)),/checkpoint terminal mismatch/);});
test("v268 conflicting equal-count checkpoint denied",t=>{const x=fixture268(t),b=x.make({...x.second.record,sequence:3,previous:attest268.checkpointDigest(x.second),incidentHead:"f".repeat(64)});assert.throws(()=>x.audit([x.first,x.second,b]),/checkpoint rollback or conflict/);});


const custody269=require("../security/v269-independent-historical-conflict-custody");
function fixture269(t){
 const x=fixture268(t),keys=["conflict-custodian269-a","conflict-custodian269-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody269.roster(x.p,x.bs,x.ws,x.wp,x.pins,x.pin,pins),chain=[x.first,x.second],tip=attest268.checkpointDigest(x.second),policy=x.x.pin;
 const artifacts=chain.map((_,i)=>({digest:createHash("sha256").update("conflict-"+i).digest("hex"),bytes:10}));
 function make(record){return {record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody269.payload(record),k.privateKey).toString("base64")}))};}
 let previous=custody269.genesis(policy,x.pin,pin);const receipts=[];
 for(let i=0;i<chain.length;i++){const c=chain[i],a=artifacts[i],r=make({sequence:i+1,previous,policy,attestorPin:x.pin,custodianPin:pin,checkpointDigest:attest268.checkpointDigest(c),incidentCount:c.record.incidentCount,incidentHead:c.record.incidentHead,artifactDigest:a.digest,artifactBytes:a.bytes});receipts.push(r);previous=custody269.receiptDigest(r);}
 function verify(rs=receipts,as=artifacts,end=previous){return custody269.verifyCustody(x.p,x.bs,x.ws,x.wp,x.pins,x.pin,chain,tip,pins,pin,rs,as,end);}
 return {x,pins,pin,receipts,artifacts,make,verify};
}
test("v269 independent conflict custody claims verify without asserting actual retention",t=>{const x=fixture269(t),v=x.verify();assert.equal(v.receiptsChecked,2);assert.equal(v.custodySignaturesChecked,4);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.authorization,"DENY");});
test("v269 missing historical custody receipt denied",t=>{const x=fixture269(t);assert.throws(()=>x.verify(x.receipts.slice(1)),/incomplete custody coverage/);});
test("v269 forged historical custody signature denied",t=>{const x=fixture269(t);x.receipts[0].signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.verify(),/custody signature mismatch/);});
test("v269 altered artifact digest denied",t=>{const x=fixture269(t);x.artifacts[0].digest="0".repeat(64);assert.throws(()=>x.verify(),/receipt binding mismatch/);});
test("v269 previous ledger witness key reuse denied",t=>{const x=fixture269(t),z=x.x;assert.throws(()=>custody269.roster(z.p,z.bs,z.ws,z.wp,z.pins,z.pin,[{...z.ws[0],id:"alternate-custodian"},x.pins[1]]),/non-independent/);});
test("v269 stale receipt terminal denied",t=>{const x=fixture269(t);assert.throws(()=>x.verify(undefined,undefined,custody269.receiptDigest(x.receipts[0])),/receipt terminal mismatch/);});


const availability270=require("../security/v270-historical-conflict-archive-availability");
function fixture270(t){
 const x=fixture269(t),z=x.x,chain=[z.first,z.second],tip=attest268.checkpointDigest(z.second),keys=["availability270-a","availability270-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody269.roster(z.p,z.bs,z.ws,z.wp,z.pins,z.pin,pins);
 let previous=custody269.genesis(z.x.pin,z.pin,pin);
 const receipts=x.receipts.map(old=>{const record={...old.record,previous,custodianPin:pin},r={record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody269.payload(record),k.privateKey).toString("base64")}))};previous=custody269.receiptDigest(r);return r;});
 function open(seq=2,ttl=30000){return availability270.createChallenge(z.p,z.bs,z.ws,z.wp,z.pins,z.pin,chain,tip,pins,pin,receipts,x.artifacts,previous,seq,ttl);}
 function responses(s){return keys.map(k=>({custodianId:k.id,signature:sign(null,availability270.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from("conflict-"+(s.challenge.artifactSequence-1))}));}
 return {open,responses};
}
test("v270 supplied conflict archive bytes and independent signatures verify",t=>{const x=fixture270(t),s=x.open(),v=s.complete(x.responses(s));assert.equal(v.responsesChecked,2);assert.equal(v.responseEvidence.length,2);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.durableConsumptionRecorded,false);assert.equal(v.authorization,"DENY");});
test("v270 same size modified conflict archive consumes failed challenge",t=>{const x=fixture270(t),s=x.open(),r=x.responses(s);r[0].artifact=Buffer.from("conflict-X");assert.throws(()=>s.complete(r),/artifact digest mismatch/);assert.throws(()=>s.complete(x.responses(s)),/already consumed/);});
test("v270 cross nonce response replay denied",t=>{const x=fixture270(t),a=x.open(),b=x.open();assert.throws(()=>b.complete(x.responses(a)),/response signature mismatch/);});
test("v270 duplicate custodian response denied",t=>{const x=fixture270(t),s=x.open(),r=x.responses(s);assert.throws(()=>s.complete([r[0],r[0]]),/duplicate custodian/);});
test("v270 historical conflict artifact selection verified",t=>{const x=fixture270(t),s=x.open(1);assert.equal(s.complete(x.responses(s)).artifactSequence,1);});
test("v270 excessive challenge lifetime denied",t=>{const x=fixture270(t);assert.throws(()=>x.open(2,60001),/invalid challenge lifetime/);});


const registry271=require("../security/v271-durable-historical-conflict-challenge-registry");
function fixture271(t){
 const x=fixture269(t),z=x.x,chain=[z.first,z.second],tip=attest268.checkpointDigest(z.second),keys=["durable271-a","durable271-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=custody269.roster(z.p,z.bs,z.ws,z.wp,z.pins,z.pin,pins),policy=z.x.pin;
 let previous=custody269.genesis(policy,z.pin,pin);
 const receipts=x.receipts.map(old=>{const record={...old.record,previous,custodianPin:pin},r={record,signatures:keys.map(k=>({custodianId:k.id,signature:sign(null,custody269.payload(record),k.privateKey).toString("base64")}))};previous=custody269.receiptDigest(r);return r;});
 const file=path.join(path.dirname(z.x.file),"challenge271.sqlite"),db=new registry271.DurableHistoricalConflictChallengeRegistry(file,policy);db.bootstrap(registry271.genesis(policy));t.after(()=>db.close());
 function open(){return db.issue(z.p,z.bs,z.ws,z.wp,z.pins,z.pin,chain,tip,pins,pin,receipts,x.artifacts,previous,2,30000);}
 function responses(s){return keys.map(k=>({custodianId:k.id,signature:sign(null,availability270.responsePayload(s.challenge,k.id),k.privateKey).toString("base64"),artifact:Buffer.from("conflict-1")}));}
 function audit(h=db.head()){return registry271.audit(file,policy,h.digest,h.count);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 const bundle={p:z.p,bundles:z.bs,witnesses:z.ws,witnessPin:z.wp,attestors:z.pins,attestorPin:z.pin,chain,checkpointTip:tip,custodians:pins,custodianPin:pin,receipts,artifacts:x.artifacts,receiptTip:previous};
 return {file,db,policy,open,responses,audit,mutate,bundle,conflictFile:z.x.file};
}
test("v271 verified challenge persists across reopen",t=>{const x=fixture271(t),s=x.open(),v=s.complete(x.responses(s));assert.equal(v.durableConsumptionRecorded,true);const d=new registry271.DurableHistoricalConflictChallengeRegistry(x.file,x.policy);try{assert.equal(d.status(s.challenge),"VERIFIED");assert.equal(x.audit().eventsChecked,3);assert.equal(x.audit().authorization,"DENY");}finally{d.close();}});
test("v271 failed challenge permanently consumed",t=>{const x=fixture271(t),s=x.open();assert.throws(()=>s.complete([]),/two custody responses/);assert.equal(x.db.status(s.challenge),"REJECTED");assert.throws(()=>s.complete(x.responses(s)),/consumed/);assert.equal(x.audit().counts.REJECTED,1);});
test("v271 stale external anchor denied",t=>{const x=fixture271(t),h=x.db.head();x.open();assert.throws(()=>x.audit(h),/external challenge head mismatch/);});
test("v271 failed terminal transaction retains pending state",t=>{const x=fixture271(t),s=x.open();x.mutate("CREATE TRIGGER reject_terminal BEFORE UPDATE ON v271_states WHEN NEW.state='VERIFIED' BEGIN SELECT RAISE(ABORT,'synthetic terminal failure'); END;");assert.throws(()=>s.complete(x.responses(s)),/synthetic terminal failure/);assert.equal(x.audit().counts.PENDING,1);assert.throws(()=>s.complete(x.responses(s)),/consumed/);});
test("v271 tampered terminal evidence denied",t=>{const x=fixture271(t),s=x.open();s.complete(x.responses(s));x.mutate("UPDATE v271_events SET evidence='null' WHERE state='VERIFIED'");assert.throws(()=>x.audit(),/event digest mismatch/);});
test("v271 failed issue leaves no orphaned state",t=>{const x=fixture271(t),h=x.db.head();x.mutate("CREATE TRIGGER reject_issue BEFORE INSERT ON v271_events BEGIN SELECT RAISE(ABORT,'synthetic issue failure'); END;");assert.throws(()=>x.open(),/synthetic issue failure/);assert.deepEqual(x.db.head(),h);assert.equal(x.audit().total,0);});

const evidence272=require("../security/v272-historical-conflict-challenge-response-evidence");
function fixture272(t){
 const x=fixture271(t);
 function audit(bs=[x.bundle],h=x.db.head(),callback){return evidence272.auditResponses(x.file,x.policy,h.digest,h.count,bs,callback);}
 function rewrite(fn){const d=new DatabaseSync(x.file);try{const rows=d.prepare("SELECT * FROM v271_events ORDER BY sequence").all();let prev=registry271.genesis(x.policy);for(const r of rows){fn(r);const digest=createHash("sha256").update(JSON.stringify([registry271.DOMAIN,"EVENT",r.sequence,prev,r.nonce,r.binding,r.state,r.evidence])).digest("hex");d.prepare("UPDATE v271_events SET previous=?,evidence=?,digest=? WHERE sequence=?").run(prev,r.evidence,digest,r.sequence);prev=digest;}d.prepare("UPDATE v271_head SET digest=?").run(prev);}finally{d.close();}}
 return {x,audit,rewrite};
}
test("v272 historical conflict signatures independently reverified",t=>{const x=fixture272(t),s=x.x.open();s.complete(x.x.responses(s));const v=x.audit();assert.equal(v.historicalResponsesReverified,true);assert.equal(v.historicalResponseSignaturesChecked,2);assert.equal(v.historicalArtifactBytesReverified,false);assert.equal(v.historicalDeadlineIndependentlyVerified,false);assert.equal(v.authorization,"DENY");});
test("v272 forged historical signature denied despite rehashed events",t=>{const x=fixture272(t),s=x.x.open();s.complete(x.x.responses(s));x.rewrite(r=>{if(r.state==="VERIFIED"){const p=JSON.parse(r.evidence);p[0].signature=Buffer.alloc(64).toString("base64");r.evidence=JSON.stringify(p);}});assert.throws(()=>x.audit(),/historical response signature mismatch/);});
test("v272 missing historical custody bundle denied",t=>{const x=fixture272(t);x.x.open();assert.throws(()=>x.audit([]),/bundle missing/);});
test("v272 unused custody bundle prevents prefix callback",t=>{const x=fixture272(t);let called=false;assert.throws(()=>x.audit(undefined,undefined,()=>{called=true;}),/coverage mismatch/);assert.equal(called,false);});
test("v272 rejected challenge contributes no verified signatures",t=>{const x=fixture272(t),s=x.x.open();assert.throws(()=>s.complete([]),/two custody responses/);const v=x.audit();assert.equal(v.counts.REJECTED,1);assert.equal(v.historicalResponseSignaturesChecked,0);});
test("v272 historical response replay across challenge nonces denied",t=>{const x=fixture272(t),a=x.x.open(),b=x.x.open();a.complete(x.x.responses(a));b.complete(x.x.responses(b));let first;x.rewrite(r=>{if(r.state==="VERIFIED"){if(first===undefined)first=r.evidence;else r.evidence=first;}});assert.throws(()=>x.audit(),/historical response signature mismatch/);});


const attest273=require("../security/v273-independent-historical-conflict-challenge-attestation");
function fixture273(t){
 const x=fixture271(t),s=x.open();s.complete(x.responses(s));
 const keys=["ledger273-a","ledger273-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),p=x.bundle.p,bs=[x.bundle],pin=attest273.roster(p,bs,pins),h=x.db.head();
 function make(record){return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,attest273.payload(record),k.privateKey).toString("base64")}))};}
 const first=make({sequence:1,previous:attest273.genesis(x.policy,pin),policy:x.policy,witnessPin:pin,eventCount:0,eventHead:registry271.genesis(x.policy)});
 const second=make({...first.record,sequence:2,previous:attest273.checkpointDigest(first),eventCount:h.count,eventHead:h.digest});
 function tip(c){return attest273.checkpointDigest(c[c.length-1]);}
 function audit(c=[first,second],end=tip(c)){return attest273.auditAttested(x.file,p,x.policy,h.digest,h.count,bs,pins,pin,c,end);}
 function compare(a,b){return attest273.compare(p,bs,pins,pin,a,b,tip(a),tip(b));}
 return {x,p,bs,pins,pin,first,second,make,audit,compare,tip};
}
test("v273 independent witnesses verify historical conflict challenge checkpoints",t=>{const x=fixture273(t),v=x.audit();assert.equal(v.checkpointsChecked,2);assert.equal(v.witnessSignaturesChecked,4);assert.equal(v.historicalPrefixesReverified,true);assert.equal(v.historicalResponseSignaturesChecked,2);assert.equal(v.authorization,"DENY");});
test("v273 forged witness signature denied",t=>{const x=fixture273(t);x.second.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.audit(),/witness signature mismatch/);});
test("v273 signed conflict identification independent of branch order",t=>{const x=fixture273(t),a=[x.first,x.second],b=[x.first,x.make({...x.second.record,eventHead:"f".repeat(64)})];const v=x.compare(a,b);assert.equal(v.verdict,"CHALLENGE_LEDGER_SPLIT_VIEW");assert.equal(v.incidentId,x.compare(b,a).incidentId);});
test("v273 nested historical witness key reuse denied",t=>{const x=fixture273(t),old=x.bs[0].bundles[0].witnesses[0];assert.throws(()=>attest273.roster(x.p,x.bs,[{...old,id:"alternate-witness"},x.pins[1]]),/non-independent/);});
test("v273 stale checkpoint terminal denied",t=>{const x=fixture273(t);assert.throws(()=>x.audit(undefined,x.tip([x.first])),/checkpoint terminal mismatch/);});
test("v273 false historical prefix denied despite valid signatures",t=>{const x=fixture273(t),a=x.make({...x.first.record,eventCount:1,eventHead:"f".repeat(64)}),b=x.make({...x.second.record,previous:x.tip([a])});assert.throws(()=>x.audit([a,b]),/historical ledger prefix mismatch/);});

const integrity274=require("../security/v274-consolidated-constitutional-evidence-integrity");
function fixture274(t){
 const z=fixture273(t),x=z.x,b=x.bundle,c=b.chain[b.chain.length-1].record,h=x.db.head(),chain=[z.first,z.second];
 const input={conflictFile:x.conflictFile,challengeFile:x.file,policy:x.policy,conflictHead:c.incidentHead,conflictCount:c.incidentCount,challengeHead:h.digest,challengeCount:h.count,bundle:b,witnesses:z.pins,witnessPin:z.pin,chain,terminal:z.tip(chain)};
 return {input,z,audit(overrides={}){return integrity274.audit({...input,...overrides});}};
}
test("v274 consolidated anchored local evidence remains fail closed",t=>{const x=fixture274(t),v=x.audit();assert.equal(v.incidentsChecked,1);assert.equal(v.eventsChecked,3);assert.equal(v.verifiedChallengesChecked,1);assert.equal(v.recoveryBlocked,true);assert.equal(v.atomicCrossRegistrySnapshot,false);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.authorization,"DENY");assert.equal(v.releaseAllowed,false);assert.equal(v.reportDigest,x.audit().reportDigest);});
test("v274 substituted conflict head denied",t=>{const x=fixture274(t);assert.throws(()=>x.audit({conflictHead:"f".repeat(64)}),/terminal quarantine binding mismatch/);});
test("v274 substituted challenge head denied",t=>{const x=fixture274(t);assert.throws(()=>x.audit({challengeHead:"f".repeat(64)}),/terminal ledger binding mismatch/);});
test("v274 same registry path denied",t=>{const x=fixture274(t);assert.throws(()=>x.audit({challengeFile:x.input.conflictFile}),/distinct registry paths/);});
test("v274 unrecognized authority field denied",t=>{const x=fixture274(t);assert.throws(()=>x.audit({authorization:"ALLOW"}),/invalid integration record/);});
test("v274 historical conflict deletion prevents consolidated result",t=>{const x=fixture274(t),d=new DatabaseSync(x.input.conflictFile);try{d.exec("DELETE FROM v267_incidents");}finally{d.close();}assert.throws(()=>x.audit(),/quarantine history incomplete/);});


const dependency275=require("../security/v275-consolidated-evidence-dependency-audit");
test("v275 consolidated evidence reports unresolved trust conditions",t=>{const x=fixture274(t),v=dependency275.audit(x.input);assert.equal(v.authorization,"DENY");assert.equal(v.cyclicEvidenceDependencies,false);assert.equal(v.unresolvedTrustConditions.length,5);assert.equal(v.moduleDependencyGraphVerified,false);assert.equal(v.dependencyAuditDigest,dependency275.audit(x.input).dependencyAuditDigest);});
test("v275 cyclic evidence denied before cryptographic processing",()=>{const x={};x.self=x;assert.throws(()=>dependency275.inspect(x),/cyclic evidence dependency/);});
test("v275 shared acyclic references allowed",()=>{const x={value:1};assert.equal(dependency275.inspect({a:x,b:x}).nodes,2);});
test("v275 accessors rejected without invocation",()=>{let called=false;const x={get value(){called=true;return 1;}};assert.throws(()=>dependency275.inspect(x),/invalid evidence descriptor/);assert.equal(called,false);});
test("v275 hidden fields and sparse arrays denied",()=>{const x=Object.defineProperty({},"hidden",{value:1});assert.throws(()=>dependency275.inspect(x),/invalid evidence descriptor/);assert.throws(()=>dependency275.inspect(new Array(2)),/invalid evidence array/);});
test("v275 excessive nesting denied",()=>{let x={};for(let i=0;i<34;i++)x={next:x};assert.throws(()=>dependency275.inspect(x),/graph budget exceeded/);});
test("v275 tampered registry anchor prevents dependency report",t=>{const x=fixture274(t);assert.throws(()=>dependency275.audit({...x.input,challengeHead:"f".repeat(64)}),/terminal ledger binding mismatch/);});


const source276=require("../security/v276-constitutional-source-integrity-gate");
function fixture276(){
 const root="v276-root.js",leaf="v275-leaf.js",sources=[{name:root,source:'require("./v275-leaf")'},{name:leaf,source:'"use strict";'}];
 const manifest=sources.map((s,i)=>({name:s.name,sha256:createHash("sha256").update(s.source).digest("hex"),dependencies:i===0?[leaf]:[],domain:"PALACO-INDUSTRIE/v"+(276-i)+"/test/1"}));
 function anchor(){return createHash("sha256").update(JSON.stringify([source276.DOMAIN,root,manifest.map(m=>({...m,dependencies:[...m.dependencies].sort()})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)])).digest("hex");}
 function audit(pin=anchor()){return source276.audit(root,manifest,sources,pin);}
 return {root,leaf,sources,manifest,anchor,audit};
}
test("v276 anchored declared source graph verifies without runtime authority",()=>{const x=fixture276(),v=x.audit();assert.equal(v.modulesChecked,2);assert.equal(v.declaredGraphAcyclic,true);assert.equal(v.actualImportsIndependentlyParsed,false);assert.equal(v.authorization,"DENY");});
test("v276 source substitution denied",()=>{const x=fixture276();x.sources[0].source+=" ";assert.throws(()=>x.audit(),/source digest mismatch/);});
test("v276 manifest substitution denied by external pin",()=>{const x=fixture276(),pin=x.anchor();x.manifest[0].dependencies=[];assert.throws(()=>x.audit(pin),/manifest anchor mismatch/);});
test("v276 cyclic declared dependencies denied",()=>{const x=fixture276();x.manifest[1].dependencies=[x.root];assert.throws(()=>x.audit(),/cyclic module declaration/);});
test("v276 missing declared dependency denied",()=>{const x=fixture276();x.manifest[0].dependencies=["v999-missing.js"];assert.throws(()=>x.audit(),/missing declared dependency/);});
test("v276 unreachable module denied",()=>{const x=fixture276();x.manifest[0].dependencies=[];assert.throws(()=>x.audit(),/unreachable module declaration/);});
test("v276 duplicate cryptographic domain denied",()=>{const x=fixture276();x.manifest[1].domain=x.manifest[0].domain;assert.throws(()=>x.audit(),/duplicate module declaration/);});


const imports277=require("../security/v277-static-import-evidence-binding");
function fixture277(){
 const x=fixture276(),reports=x.manifest.map(m=>({name:m.name,sourceDigest:m.sha256,imports:[...m.dependencies],dynamicImports:0,unsupportedSyntax:0}));
 function pin(){return createHash("sha256").update(JSON.stringify([imports277.DOMAIN,x.anchor(),reports.map(r=>({...r,imports:[...r.imports].sort()})).sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)])).digest("hex");}
 function audit(anchor=pin()){return imports277.audit(x.root,x.manifest,x.sources,x.anchor(),reports,anchor);}
 return {x,reports,pin,audit};
}
test("v277 anchored parser reports match manifest without claiming parser execution",()=>{const x=fixture277(),v=x.audit();assert.equal(v.parserReportsChecked,2);assert.equal(v.reportedImportsMatchManifest,true);assert.equal(v.actualImportsIndependentlyParsed,false);assert.equal(v.parserProvenanceVerified,false);assert.equal(v.authorization,"DENY");});
test("v277 undeclared reported import denied",()=>{const x=fixture277();x.reports[0].imports.push("v999-hidden.js");assert.throws(()=>x.audit(),/declared import mismatch/);});
test("v277 dynamic import evidence denied",()=>{const x=fixture277();x.reports[0].dynamicImports=1;assert.throws(()=>x.audit(),/unresolved import syntax/);});
test("v277 unsupported syntax evidence denied",()=>{const x=fixture277();x.reports[0].unsupportedSyntax=1;assert.throws(()=>x.audit(),/unresolved import syntax/);});
test("v277 missing report denied",()=>{const x=fixture277();x.reports.pop();assert.throws(()=>x.audit(),/incomplete parser report coverage/);});
test("v277 substituted source digest denied",()=>{const x=fixture277();x.reports[0].sourceDigest="f".repeat(64);assert.throws(()=>x.audit(),/parser report source binding mismatch/);});
test("v277 substituted report anchor denied",()=>{const x=fixture277();assert.throws(()=>x.audit("f".repeat(64)),/parser report anchor mismatch/);});


const provenance278=require("../security/v278-independent-parser-provenance");
function fixture278(){
 const x=fixture277(),parser=Buffer.from("synthetic parser fixture"),config=Buffer.from("{}"),hash=b=>createHash("sha256").update(b).digest("hex");
 const keys=["parser278-a","parser278-b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()})),pin=provenance278.roster(pins),pd=hash(parser),cd=hash(config);
 const record={parser:"fixture-parser",version:"1.0.0",parserDigest:pd,configurationDigest:cd,manifestDigest:x.x.anchor(),reportDigest:x.pin(),witnessPin:pin};
 function make(r=record){return {record:r,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,provenance278.payload(r),k.privateKey).toString("base64")}))};}
 function audit(c=make(),pb=parser,cb=config,wp=pin){return provenance278.audit(x.x.root,x.x.manifest,x.x.sources,x.x.anchor(),x.reports,x.pin(),pb,cb,pd,cd,pins,wp,c);}
 return {x,parser,config,pins,pin,record,make,audit};
}
test("v278 signed parser provenance claims verify but do not assert parser execution",()=>{const x=fixture278(),v=x.audit();assert.equal(v.parserWitnessSignaturesChecked,2);assert.equal(v.parserArtifactBytesVerified,true);assert.equal(v.actualImportsIndependentlyParsed,false);assert.equal(v.parserProvenanceVerified,false);assert.equal(v.authorization,"DENY");});
test("v278 parser artifact substitution denied",()=>{const x=fixture278();assert.throws(()=>x.audit(undefined,Buffer.from("substituted")),/parser artifact anchor mismatch/);});
test("v278 configuration artifact substitution denied",()=>{const x=fixture278();assert.throws(()=>x.audit(undefined,undefined,Buffer.from("changed")),/parser artifact anchor mismatch/);});
test("v278 signed report digest substitution denied",()=>{const x=fixture278();assert.throws(()=>x.audit(x.make({...x.record,reportDigest:"f".repeat(64)})),/parser claim binding mismatch/);});
test("v278 forged witness signature denied",()=>{const x=fixture278(),c=x.make();c.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>x.audit(c),/parser witness signature mismatch/);});
test("v278 duplicate witness key under alternate identity denied",()=>{const x=fixture278();assert.throws(()=>provenance278.roster([x.pins[0],{...x.pins[0],id:"alternate"}]),/duplicate witness key/);});
test("v278 substituted witness anchor denied",()=>{const x=fixture278();assert.throws(()=>x.audit(undefined,undefined,undefined,"f".repeat(64)),/parser witness anchor mismatch/);});


const syntax279=require("../security/v279-isolated-syntax-reproduction");
function fixture279(code){
 const x=fixture276();x.sources[0].source=code;x.manifest[0].sha256=createHash("sha256").update(code).digest("hex");
 return {x,audit(){return syntax279.audit(x.root,x.manifest,x.sources,x.anchor());}};
}
test("v279 anchored CommonJS syntax reproduction does not execute source",()=>{const x=fixture279('throw new Error("must not execute"); require("./v275-leaf");'),v=x.audit();assert.equal(v.syntaxChecksPassed,2);assert.equal(v.sourceExecuted,false);assert.equal(v.actualImportsIndependentlyParsed,false);assert.equal(v.isolatedSandboxVerified,false);assert.equal(v.authorization,"DENY");assert.equal(v.syntaxReportDigest,x.audit().syntaxReportDigest);});
test("v279 invalid JavaScript denied despite matching source anchor",()=>{const x=fixture279("const = ;");assert.throws(()=>x.audit(),/syntax check failed/);});
test("v279 CommonJS profile rejects static ESM import syntax",()=>{const x=fixture279('import x from "./v275-leaf.js";');assert.throws(()=>x.audit(),/syntax check failed/);});
test("v279 syntax check does not claim dynamic import detection",()=>{const x=fixture279('import("./v275-leaf.js");');assert.equal(x.audit().actualImportsIndependentlyParsed,false);});
test("v279 modified source fails before syntax reproduction",()=>{const x=fixture279("const x=1;");x.x.sources[0].source+=" ";assert.throws(()=>x.audit(),/source digest mismatch/);});
test("v279 aggregate syntax budget enforced",()=>{const x=fixture279("//"+"a".repeat(2000000));assert.throws(()=>x.audit(),/syntax reproduction budget exceeded/);});


const ast280=require("../security/v280-static-ast-import-audit");
function astProgram280(expression){return {type:"Program",body:[{type:"ExpressionStatement",expression}]};}
function require280(value){return astProgram280({type:"CallExpression",callee:{type:"Identifier",name:"require"},arguments:[{type:"Literal",value}]});}
test("v280 direct literal CommonJS import normalized",()=>{assert.deepEqual(ast280.extract(require280("./v275-leaf")),["v275-leaf.js"]);assert.deepEqual(ast280.extract(require280("node:crypto")),[]);});
test("v280 dynamic import expression denied",()=>{assert.throws(()=>ast280.extract(astProgram280({type:"ImportExpression",source:{type:"Literal",value:"./v275-leaf"}})),/unsupported import syntax/);});
test("v280 aliased require denied",()=>{assert.throws(()=>ast280.extract(astProgram280({type:"Identifier",name:"require"})),/unsupported require reference/);});
test("v280 computed require denied",()=>{const a=require280("./v275-leaf");a.body[0].expression.arguments=[{type:"Identifier",name:"target"}];assert.throws(()=>ast280.extract(a),/unsupported require reference/);});
test("v280 unknown package specifier denied",()=>{assert.throws(()=>ast280.extract(require280("unknown-package")),/unsupported module specifier/);});
test("v280 missing host parser adapter denied",()=>{const x=fixture276();assert.throws(()=>ast280.audit(x.root,x.manifest,x.sources,x.anchor()),/adapter unavailable/);});
test("v280 host AST reports bound to declared graph without claiming parser provenance",()=>{const x=fixture276(),parse=s=>s===x.sources[0].source?require280("./v275-leaf"):{type:"Program",body:[]};const v=ast280.audit(x.root,x.manifest,x.sources,x.anchor(),parse);assert.equal(v.astReportsChecked,2);assert.equal(v.adapterReportedImportsMatch,true);assert.equal(v.actualImportsIndependentlyParsed,false);assert.equal(v.authorization,"DENY");});
test("v280 omitted declared import in host AST denied",()=>{const x=fixture276();assert.throws(()=>ast280.audit(x.root,x.manifest,x.sources,x.anchor(),()=>({type:"Program",body:[]})),/AST import mismatch/);});
