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
test("v221 reserves ambiguous readback and demands signed evidence",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 assert.equal(z.recovery.status(c).verdict,"RECOVERY_REQUIRES_SIGNED_OFFLINE_EVIDENCE");
 assert.equal(z.recovery.head().sequence,0);
});
test("v221 reconciles burned readback with verified offline receipt without a network call",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 const out=z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 assert.equal(out.outcome,"VERIFIED");assert.equal(out.authorization,"DENY");
 assert.equal(z.recovery.audit(z.recovery.head(),z.w.trust,z.p).recovered,1);
 assert.equal(z.registry.db.prepare("SELECT COUNT(*) AS n FROM v219_events").get().n,1);
});
test("v221 crash after v219 receipt commit reconciles same event exactly once",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.registry.receive(packet,z.w.trust,z.p);
 const before=z.registry.head(z.p);
 const out=z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 assert.equal(out.outcome,"VERIFIED");
 assert.deepEqual(z.registry.head(z.p),before);
 assert.equal(z.recovery.audit(z.recovery.head(),z.w.trust,z.p).recovered,1);
});
test("v221 cannot recover an unreserved readback",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 assert.throws(()=>z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p),
  /no reserved retrieval for recovery/);
});
test("v221 rejects forged retrieval signatures before writing a recovery record",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 const reply=response(z.w,packet,c);reply.signature="!";
 assert.throws(()=>z.recovery.reconcile(c,reply,z.w.trust,z.p),
  /invalid retrieval signature encoding/);
 assert.equal(z.recovery.head().sequence,0);
});
test("v221 rejects a valid response for a different nonce",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 assert.throws(()=>z.recovery.reconcile(c,response(z.w,packet,challenge()),z.w.trust,z.p),
  /retrieval proof\/receipt binding mismatch/);
});
test("v221 refuses repeated recovery after successful reconciliation",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 const reply=response(z.w,packet,c);
 z.recovery.reconcile(c,reply,z.w.trust,z.p);
 assert.throws(()=>z.recovery.reconcile(c,reply,z.w.trust,z.p),
  /completed retrieval cannot be recovered twice/);
});
test("v221 accepted receipt remains in separate recovery audit after facade recreation",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 const head=z.recovery.head();
 const again=new DurableReceiptRecovery(new RemoteEpochRetriever(z.registry));
 assert.equal(again.audit(head,z.w.trust,z.p).recovered,1);
});
test("v221 contradictory signed receipt for same publication permanently quarantines",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.registry.receive(packet,z.w.trust,z.p);
 const conflicting=signed(z.w,z.issued.checkpoint,0,
  {publicationId:packet.receipt.publicationId,checkpointHash:"f".repeat(64)});
 const out=z.recovery.reconcile(c,response(z.w,conflicting,c),z.w.trust,z.p);
 assert.equal(out.verdict,"SIGNED_RECOVERY_PACKET_SPLIT_VIEW_QUARANTINED");
 assert.equal(z.recovery.status(c).verdict,"DURABLE_RECOVERY_QUARANTINED");
 assert.equal(z.recovery.audit(z.recovery.head(),z.w.trust,z.p).verdict,
  "SIGNED_RECOVERY_CONFLICT_QUARANTINED");
});
test("v221 signed contradiction blocks another offline recovery attempt",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);z.registry.receive(packet,z.w.trust,z.p);
 const conflicting=signed(z.w,z.issued.checkpoint,0,
  {publicationId:packet.receipt.publicationId,checkpointHash:"f".repeat(64)});
 z.recovery.reconcile(c,response(z.w,conflicting,c),z.w.trust,z.p);
 assert.throws(()=>z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p),
  /recovery quarantine persists/);
});
test("v221 deleting recovered history fails independently retained latest head",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 const head=z.recovery.head();
 z.recovery.db.exec("DELETE FROM v221_recoveries");
 assert.throws(()=>z.recovery.audit(head,z.w.trust,z.p),
  /externally pinned recovery rollback/);
});
test("v221 altered persisted proof signature is rejected during replay",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 const head=z.recovery.head();
 z.recovery.db.exec("UPDATE v221_recoveries SET signature='!'");
 assert.throws(()=>z.recovery.audit(head,z.w.trust,z.p),
  /invalid retrieval signature encoding/);
});
test("v221 deleted v219 receipt evidence prevents recovery audit success",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 const head=z.recovery.head();
 z.recovery.db.exec("DELETE FROM v219_events");
 assert.throws(()=>z.recovery.audit(head,z.w.trust,z.p),
  /recovery and signed receipt event diverged/);
});
test("v221 leaves original v214 quarantine and v212 publication status DENY",async t=>{
 const z=await context(t),packet=signed(z.w,z.issued.checkpoint),c=challenge();
 burn(z,packet,c);
 const r=z.recovery.reconcile(c,response(z.w,packet,c),z.w.trust,z.p);
 assert.equal(r.authorization,"DENY");
 assert.equal(z.x.registry.state().status,"QUARANTINED");
 assert.equal(z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
