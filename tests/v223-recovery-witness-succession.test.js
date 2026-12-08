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

const {RecoveryWitnessSuccession,bytes:transitionBytes223,attestBytes}=
 require("../security/v223-recovery-witness-succession");
function setup223(z){
 const base=witnessFixture(z,group("K"));
 const successor=new RecoveryWitnessSuccession(base.check,base.wit.trust);
 const second=group("S"),third=group("T");
 const retired=group("V");
 function prepare(newGroup,outgoingGroup){
  const before=successor.state().head,checkpointPin=base.check.head();
  const transition=successor.candidate(newGroup.trust,before,checkpointPin,z.w.trust,z.p);
  const a={domain:"PALACO-INDUSTRIE/v223/recovery-witness-succession/1",
   registerId:transition.registerId,generation:transition.generation,
   transitionHash:createHash("sha256").update(transitionBytes223(transition)).digest("hex"),
   checkpointRevision:transition.checkpointRevision,checkpointHash:transition.checkpointHash,
   witnessRoster:transition.incomingRoster,authorization:"DENY"};
  return {transition,attestation:a,
   oldSigs:signatures(transitionBytes223(transition),outgoingGroup),
   newSigs:signatures(transitionBytes223(transition),newGroup),
   attestSigs:signatures(attestBytes(a),newGroup),newGroup,
   prior:before,checkpointPin};
 }
 function append(p){
  return successor.append(p.transition,p.oldSigs,p.newSigs,p.newGroup.trust,
   p.attestation,p.attestSigs,p.prior,p.checkpointPin,z.w.trust,z.p);
 }
 function audit(head=successor.state().head){
  return successor.audit(head,base.check.head(),z.w.trust,z.p);
 }
 return {base,successor,second,third,retired,prepare,append,audit};
}
test("v223 cannot rotate until a v222 signed recovery checkpoint exists",async t=>{
 const z=await context(t),v=setup223(z);
 assert.throws(()=>v.successor.candidate(v.second.trust,v.successor.state().head,
  v.base.check.head(),z.w.trust,z.p),/independently retained v222 checkpoint pin mismatch/);
});
test("v223 first witness succession requires four signatures and signed generation attestation",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);
 v.base.publish(v.base.make());
 const p=v.prepare(v.second,v.base.wit),result=v.append(p);
 assert.equal(result.generation,1);assert.equal(result.authorization,"DENY");
 assert.equal(v.audit().generations,1);
});
test("v223 historical second generation replays original and new witness signatures",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);
 v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));
 const p=v.prepare(v.third,v.second);
 assert.equal(v.append(p).generation,2);
 assert.equal(v.audit().generations,2);
});
test("v223 old outgoing quorum cannot be one witness",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 const p=v.prepare(v.second,v.base.wit);p.oldSigs=p.oldSigs.slice(0,1);
 assert.throws(()=>v.append(p),/two separate outgoing signatures required/);
});
test("v223 incoming signer quorum cannot be one witness",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 const p=v.prepare(v.second,v.base.wit);p.newSigs=p.newSigs.slice(0,1);
 assert.throws(()=>v.append(p),/two separate incoming signatures required/);
});
test("v223 generation attestation requires two distinct new witnesses",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 const p=v.prepare(v.second,v.base.wit);p.attestSigs=p.attestSigs.slice(0,1);
 assert.throws(()=>v.append(p),/two separate generation signatures required/);
});
test("v223 reusing retired identity in third generation is forbidden",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));
 v.third.trust.witnesses[1].id=v.base.wit.trust.witnesses[1].id;
 const p=v.prepare(v.third,v.second);
 assert.throws(()=>v.append(p),/retired recovery signer identity or key reuse/);
});
test("v223 reusing retired public key in third generation is forbidden",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));
 v.third.trust.witnesses[1].publicKeyPem=v.base.wit.trust.witnesses[1].publicKeyPem;
 const p=v.prepare(v.third,v.second);
 assert.throws(()=>v.append(p),/retired recovery signer identity or key reuse/);
});
test("v223 reused v219 receipt signing key is never eligible for recovery succession",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.second.trust.witnesses[1].publicKeyPem=z.w.trust.witnesses[1].publicKeyPem;
 assert.throws(()=>v.prepare(v.second,v.base.wit),
  /recovery checkpoint witness reuses publication or historical checkpoint key/);
});
test("v223 tampered transition signature fails historical verification",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));const head=v.successor.state().head;
 v.successor.db.exec("UPDATE v223_transitions SET old_signatures='[]'");
 assert.throws(()=>v.audit(head),/two separate outgoing signatures required/);
});
test("v223 tampered generation attestation fails historical verification",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));const head=v.successor.state().head;
 v.successor.db.exec("UPDATE v223_attestations SET signatures_json='[]'");
 assert.throws(()=>v.audit(head),/two separate generation signatures required/);
});
test("v223 deletion of historical transition fails independently pinned latest head",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));const head=v.successor.state().head;
 v.successor.db.exec("DELETE FROM v223_transitions");
 assert.throws(()=>v.audit(head),/missing historical generation attestation|externally pinned recovery witness succession rollback/);
});
test("v223 deleted v222 recovery checkpoint invalidates succession history",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));const head=v.successor.state().head,cp=v.base.check.head();
 v.successor.db.exec("DELETE FROM v222_checkpoints");
 assert.throws(()=>v.successor.audit(head,cp,z.w.trust,z.p),
  /recovery witness handover loses signed v222 checkpoint/);
});
test("v223 replay of stale external predecessor is refused",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 const p=v.prepare(v.second,v.base.wit);p.prior={...p.prior,hash:"0".repeat(64)};
 assert.throws(()=>v.append(p),/pinned recovery succession predecessor mismatch/);
});
test("v223 historic signed witness generations never release original incident quarantine",async t=>{
 const z=await context(t);recoverOne(z);const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));
 assert.equal(v.audit().authorization,"DENY");
 assert.equal(z.x.registry.state().status,"QUARANTINED");
 assert.equal(z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
