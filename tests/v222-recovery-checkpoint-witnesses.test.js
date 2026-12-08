"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),path=require("node:path"),os=require("node:os");
const {execFileSync}=require("node:child_process");
const {generateKeyPairSync,sign,createHash,X509Certificate}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {ReviewArchive}=require("../security/v208-adjudication-archive");
const {WitnessPublicationRegistry}=require("../security/v209-witness-publication");
const {WitnessDeliveryJournal}=require("../security/v212-witness-delivery-journal");
const {RemoteStatusInquiry,statusBytes}=require("../security/v213-remote-status-inquiry");
const {RemoteConflictQuarantine}=require("../security/v214-status-conflict-quarantine");
const {IncidentCheckpointRegistry,bytes:checkpointBytes}=require("../security/v215-incident-checkpoints");
const {WitnessSuccession,transitionBytes}=require("../security/v216-witness-succession");
const {HistoricalEpochTrust,epochBytes,handoverBytes,verifyHandover}=
 require("../security/v217-historical-epoch-trust");
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v219-"));
test.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
function cert(name){
 const crt=path.join(dir,name+".crt"),key=path.join(dir,name+".key");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,
  "-out",crt,"-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost"],{stdio:"ignore"});
 return {cert:fs.readFileSync(crt,"utf8"),key:fs.readFileSync(key,"utf8")};
}
const tlsCert=cert("server"),clientCert=cert("client");
const pin=createHash("sha256").update(new X509Certificate(tlsCert.cert).publicKey.export({
 type:"spki",format:"der"})).digest("hex");
let serial=0;
function group(prefix){
 const privateKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 return {privateKeys,trust:{witnesses:privateKeys.map((k,i)=>({id:prefix+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))}};
}
function signatures(message,g,selected=[0,1]){
 return selected.map(i=>({witnessId:g.trust.witnesses[i].id,
  signature:sign(null,message,g.privateKeys[i].privateKey).toString("base64")}));
}
function fixture(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),brokerKey=generateKeyPairSync("ed25519");
 const broker=new RecoveryBroker({dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:brokerKey.privateKey.export({format:"pem",type:"pkcs8"}).toString()});
 t.after(()=>broker.close());
 const registry=new WitnessPublicationRegistry(new ReviewArchive(broker,"v201-test"));
 const journal=new WitnessDeliveryJournal(registry);
 const inquiry=new RemoteStatusInquiry(journal),guard=new RemoteConflictQuarantine(inquiry);
 const checkpoints=new IncidentCheckpointRegistry(guard);
 const status=group("W"),original=group("C"),first=group("N"),second=group("T"),third=group("U");
 const succession=new WitnessSuccession(checkpoints,original.trust);
 const config={url:"https://localhost:443/v1/witness/publish",caPem:tlsCert.cert,
  spkiSha256:pin,witnessId:"W0",
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 const publicationId="epoch-pub-"+(++serial),head=registry.archive.head();
 journal.stage(config,head,publicationId);
 const row=journal.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
 function packet(challenge,claimed){
  const payload={domain:"PALACO-INDUSTRIE/v213/status-inquiry/1",
   witnessId:"W0",publicationId,challenge,requestHash:row.request_hash,status:claimed,
   receiptDigest:claimed==="FOUND_CLAIM"?"a".repeat(64):null,authorization:"DENY"};
  return {status:payload,signature:sign(null,statusBytes(payload),
   status.privateKeys[0].privateKey).toString("base64")};
 }
 async function initialize(){
  const query=(challenge,claimed)=>guard.inquire(config,publicationId,challenge,
   status.trust,async()=>JSON.stringify(packet(challenge,claimed)));
  await query("first-"+(++serial),"FOUND_CLAIM");
  await assert.rejects(query("second-"+(++serial),"NOT_FOUND_CLAIM"),/quarantined/);
  const old=checkpoints.head(),cp=checkpoints.candidate(old.hash,status.trust);
  checkpoints.append(cp,signatures(checkpointBytes(cp),original),
   original.trust,status.trust,old.hash);
  const previous=succession.state().head,cpPin=checkpoints.head();
  const transition=succession.candidate(first.trust,previous,cpPin,status.trust);
  const signed=transitionBytes(transition);
  succession.append(transition,signatures(signed,original),signatures(signed,first),
   first.trust,previous,cpPin,status.trust);
 }
 const epochs=new HistoricalEpochTrust(succession);
 function prepare(newGroup){
  const v216Pin=succession.state().head,v215Pin=checkpoints.head();
  const previous=epochs._replay(epochs._base(v216Pin,v215Pin,status.trust));
  const candidate=epochs.candidate(newGroup.trust,v216Pin,v215Pin,status.trust);
  const signedEpoch=signatures(epochBytes(candidate.epoch),newGroup);
  const outgoing=candidate.handover?signatures(handoverBytes(candidate.handover),
    [first,second,third][previous.head.epoch-1]):null;
  const incoming=candidate.handover?signatures(handoverBytes(candidate.handover),newGroup):null;
  return {v216Pin,v215Pin,previous:previous.head,candidate,
   signedEpoch,outgoing,incoming,newGroup};
 }
 function append(p){
  return epochs.append(p.candidate,p.signedEpoch,p.outgoing,p.incoming,
   p.newGroup.trust,p.previous,p.v216Pin,p.v215Pin,status.trust);
 }
 function audit(){return epochs.audit(epochs._replay(epochs._base(succession.state().head,
   checkpoints.head(),status.trust)).head,succession.state().head,
    checkpoints.head(),status.trust);}
 return {q,registry,journal,guard,checkpoints,status,original,first,second,third,
  succession,epochs,initialize,prepare,append,audit};
}
const {EpochCheckpointIssuer,bytes:issueBytes,verifySignatures}=
 require("../security/v218-epoch-checkpoint-issuance");
function issuerSetup(x){return new EpochCheckpointIssuer(x.epochs);}
function issue(x,issuer,g){
 const p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 const previous=issuer.head(p215);
 const checkpoint=issuer.candidate(previous,p217,p216,p215,x.status.trust);
 const signed=signatures(issueBytes(checkpoint),g);
 const result=issuer.append(checkpoint,signed,previous,p217,p216,p215,x.status.trust);
 return {checkpoint,signed,result,p215,p216,p217,previous};
}
function verify(x,issuer,head){
 const p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 return issuer.audit(head,p217,p216,p215,x.status.trust);
}
const {IndependentEpochPublications,receiptBytes,verifyReceipt}=
 require("../security/v219-independent-epoch-publications");
let receiptId=0;
function pins(x,issuer){
 const v215=x.checkpoints.head(),v216=x.succession.state().head;
 const v217=x.epochs._replay(x.epochs._base(v216,v215,x.status.trust)).head;
 return {v215,v216,v217,v218:issuer.head(v215),incidentTrust:x.status.trust};
}
function witnesses(){return group("R");}
function signed(w,checkpoint,n=0,overrides={}){
 const receipt={domain:"PALACO-INDUSTRIE/v219/independent-epoch-publication/1",
  registerId:checkpoint.registerId,witnessId:w.trust.witnesses[n].id,
  revision:checkpoint.revision,epoch:checkpoint.epoch,
  checkpointHash:require("node:crypto").createHash("sha256").update(issueBytes(checkpoint)).digest("hex"),
  publicationId:"v219-"+(++receiptId),authorization:"DENY",...overrides};
 return {receipt,signature:sign(null,receiptBytes(receipt),
   w.privateKeys[n].privateKey).toString("base64")};
}
async function ready(t){
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x),issued=issue(x,issuer,x.first);
 const registry=new IndependentEpochPublications(issuer),w=witnesses();
 return {x,issuer,issued,registry,w};
}

const https=require("node:https");
const {proofBytes,fetchReceipt,RemoteEpochRetriever,endpoint}=
 require("../security/v220-remote-epoch-retrieval");
let challengeCounter=0;
function challenge(){return (++challengeCounter).toString(16).padStart(64,"0");}
function response(w,packet,c,overrides={}){
 const proof={domain:"PALACO-INDUSTRIE/v220/remote-epoch-retrieval/1",
  witnessId:packet.receipt.witnessId,publicationId:packet.receipt.publicationId,
  challenge:c,packetHash:createHash("sha256").update(Buffer.from(JSON.stringify(packet))).digest("hex"),
  authorization:"DENY",...overrides};
 const index=w.trust.witnesses.findIndex(x=>x.id===proof.witnessId);
 const signature=sign(null,proofBytes(proof),w.privateKeys[index>=0?index:0].privateKey)
   .toString("base64");
 return {packet,proof,signature};
}
async function setupRemote(t){
 const z=await ready(t),p=pins(z.x,z.issuer);
 const retriever=new RemoteEpochRetriever(z.registry);
 const config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,clientCertificatePem:clientCert.cert,
  clientPrivateKeyPem:clientCert.key,spkiSha256:pin,witnessId:"R0"};
 return {...z,p,retriever,config};
}

const {DurableReceiptRecovery}=require("../security/v221-durable-receipt-recovery");
function build(){return {recovery:null};}
function burn(z,packet,c){
 z.retriever.db.prepare("INSERT INTO v220_retrievals VALUES(?,?,?,?,'UNCERTAIN',NULL,NULL,NULL,NULL)")
  .run(c,packet.receipt.publicationId,packet.receipt.witnessId,z.config.spkiSha256);
}
async function context(t){
 const z=await setupRemote(t);
 const recovery=new DurableReceiptRecovery(z.retriever);
 return {...z,recovery};
}

const {IndependentRecoveryCheckpoints,bytes:checkpointBytes222,NO_QUARANTINE}=
 require("../security/v222-recovery-checkpoint-witnesses");
function witnessFixture(z,wit=group("K")){
 const check=new IndependentRecoveryCheckpoints(z.recovery);
 const predecessor=check.head();
 const make=()=>check.candidate(check.head(),wit.trust,z.w.trust,z.p);
 const signCheckpoint=(cp,selected=[0,1])=>signatures(checkpointBytes222(cp),wit,selected);
 const publish=(cp,receipts=signCheckpoint(cp),prev=check.head())=>
   check.append(cp,receipts,prev,wit.trust,z.w.trust,z.p);
 const audit=(anchor=check.head())=>check.audit(anchor,wit.trust,z.w.trust,z.p);
 return {check,wit,predecessor,make,signCheckpoint,publish,audit};
}
function recoverOne(z,n=0){
 const packet=signed(z.w,z.issued.checkpoint,n),c=challenge();
 z.retriever.db.prepare("INSERT INTO v220_retrievals VALUES(?,?,?,?,'UNCERTAIN',NULL,NULL,NULL,NULL)")
  .run(c,packet.receipt.publicationId,packet.receipt.witnessId,z.config.spkiSha256);
 return {packet,c,result:z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p)};
}
test("v222 refuses empty historical evidence checkpoint",async t=>{
 const z=await context(t),v=witnessFixture(z);
 assert.throws(v.make,/no recovered signed evidence to checkpoint/);
});
test("v222 two independent Ed25519 witnesses seal v221 recovery and v219 receipts",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 const cp=v.make(),result=v.publish(cp);
 assert.equal(result.witnesses,2);assert.equal(result.authorization,"DENY");
 assert.equal(v.audit().checkpoints,1);
});
test("v222 a single recovery checkpoint witness is insufficient",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z),cp=v.make();
 assert.throws(()=>v.publish(cp,v.signCheckpoint(cp,[0])),
 /two separate recovery checkpoint signatures required/);
});
test("v222 duplicate signer identity does not satisfy dual witness quorum",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z),cp=v.make();
 assert.throws(()=>v.publish(cp,v.signCheckpoint(cp,[0,0])),
 /duplicate or untrusted recovery checkpoint signer/);
});
test("v222 rejects a recovery witness that reuses a v219 publication key",async t=>{
 const z=await context(t);recoverOne(z);const wit=group("K");
 wit.trust.witnesses[0].publicKeyPem=z.w.trust.witnesses[0].publicKeyPem;
 const v=witnessFixture(z,wit);
 assert.throws(v.make,/reuses publication or historical checkpoint key/);
});
test("v222 rejects a recovery witness that reuses a historical epoch signer key",async t=>{
 const z=await context(t);recoverOne(z);const wit=group("K");
 wit.trust.witnesses[0].publicKeyPem=z.x.first.trust.witnesses[0].publicKeyPem;
 const v=witnessFixture(z,wit);
 assert.throws(v.make,/reuses publication or historical checkpoint key/);
});
test("v222 substituted signed recovery chain digest invalidates signatures",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z),cp=v.make();
 const receipts=v.signCheckpoint(cp);
 assert.throws(()=>v.publish({...cp,recoveryHash:"0".repeat(64)},receipts),
 /recovery checkpoint signature mismatch/);
});
test("v222 signer public key substitution fails historical audit",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z),cp=v.make();
 v.publish(cp);const pin=v.check.head();
 const other=group("Z");
 assert.throws(()=>v.check.audit(pin,other.trust,z.w.trust,z.p),
 /recovery signer roster mismatch/);
});
test("v222 unchanged recovery evidence cannot be checkpointed twice",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 v.publish(v.make());
 assert.throws(v.make,/repeated checkpoint for unchanged recovery evidence/);
});
test("v222 two successive recovery checkpoints form a verified immutable-by-API chain",async t=>{
 const z=await context(t);recoverOne(z,0);const v=witnessFixture(z);
 v.publish(v.make());
 recoverOne(z,1);
 v.publish(v.make());
 assert.equal(v.audit().checkpoints,2);
});
test("v222 removal of recovery evidence invalidates historical checkpoint replay",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 v.publish(v.make());const pin=v.check.head();
 v.check.db.exec("DELETE FROM v221_recoveries");
 assert.throws(()=>v.audit(pin),/historical recovery checkpoint chain altered|externally pinned recovery rollback/);
});
test("v222 deletion of linked v219 receipt fails recovery checkpoint verification",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 v.publish(v.make());const pin=v.check.head();
 v.check.db.exec("DELETE FROM v219_events");
 assert.throws(()=>v.audit(pin),/recovery and signed receipt event diverged/);
});
test("v222 removal of checkpoint is detected by independently retained head",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 v.publish(v.make());const pin=v.check.head();
 v.check.db.exec("DELETE FROM v222_checkpoints");
 assert.throws(()=>v.audit(pin),/externally pinned recovery checkpoint rollback or replacement/);
});
test("v222 signed conflicting recovery can be sealed without release",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.registry.receive(packet,z.w.trust,z.p);
 const conflict=signed(z.w,z.issued.checkpoint,0,
  {publicationId:packet.receipt.publicationId,checkpointHash:"f".repeat(64)});
 z.recovery.reconcile(c,response(z.w,conflict,c),z.w.trust,z.p);
 const v=witnessFixture(z),cp=v.make();
 assert.notEqual(cp.quarantineHash,NO_QUARANTINE);
 assert.equal(v.publish(cp).authorization,"DENY");
 assert.equal(v.audit().quarantined,true);
});
test("v222 deleted recovery quarantine fails signed checkpoint audit",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);z.registry.receive(packet,z.w.trust,z.p);
 const conflict=signed(z.w,z.issued.checkpoint,0,
  {publicationId:packet.receipt.publicationId,checkpointHash:"f".repeat(64)});
 z.recovery.reconcile(c,response(z.w,conflict,c),z.w.trust,z.p);
 const v=witnessFixture(z);v.publish(v.make());const head=v.check.head();
 z.recovery.db.exec("DELETE FROM v221_quarantine");
 assert.throws(()=>v.audit(head),/signed quarantine evidence no longer exists|latest signed recovery checkpoint does not cover current evidence/);
});
test("v222 re-created checkpoint facade audits historical signatures without network",async t=>{
 const z=await context(t);recoverOne(z);const v=witnessFixture(z);
 v.publish(v.make());const pin=v.check.head();
 const again=new IndependentRecoveryCheckpoints(new DurableReceiptRecovery(
   new RemoteEpochRetriever(z.registry)));
 assert.equal(again.audit(pin,v.wit.trust,z.w.trust,z.p).checkpoints,1);
 assert.equal(z.x.registry.state().status,"QUARANTINED");
 assert.equal(z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
