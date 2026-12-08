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
const {genesis,bytes,verifyCheckpoint,IncidentCheckpointRegistry}=
 require("../security/v215-incident-checkpoints");
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v215-"));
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
let index=0;
function setup(t){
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
 const statusKeys=Array.from({length:2},()=>generateKeyPairSync("ed25519"));
 const statusTrust={witnesses:statusKeys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const signers=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const signerTrust={witnesses:signers.map((k,i)=>({id:"C"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head=registry.archive.head(),config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,spkiSha256:pin,witnessId:"W0",
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 const publicationId="checkpoint-pub-"+(++index);
 journal.stage(config,head,publicationId);
 const row=journal.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
 function packet(challenge,state){
  const payload={domain:"PALACO-INDUSTRIE/v213/status-inquiry/1",
   witnessId:"W0",publicationId,challenge,requestHash:row.request_hash,status:state,
   receiptDigest:state==="FOUND_CLAIM"?"a".repeat(64):null,authorization:"DENY"};
  return {status:payload,signature:sign(null,statusBytes(payload),
   statusKeys[0].privateKey).toString("base64")};
 }
 const query=(challenge,state)=>guard.inquire(config,publicationId,challenge,statusTrust,
  async()=>JSON.stringify(packet(challenge,state)));
 async function incident(){
  await query("first-"+(++index),"FOUND_CLAIM");
  await assert.rejects(query("second-"+(++index),"NOT_FOUND_CLAIM"),/quarantined/);
 }
 const signCheckpoint=(cp,selected=[0,1])=>selected.map(i=>({witnessId:"C"+i,
  signature:sign(null,bytes(cp),signers[i].privateKey).toString("base64")}));
 function append(){
  const previous=checkpoints.head(),cp=checkpoints.candidate(previous.hash,statusTrust);
  const receipts=signCheckpoint(cp);
  return {cp,receipts,result:checkpoints.append(cp,receipts,signerTrust,statusTrust,previous.hash)};
 }
 return {q,broker,registry,journal,inquiry,guard,checkpoints,statusTrust,
  signerTrust,signers,signCheckpoint,incident,append,query};
}
test("v215 genesis checkpoint anchor is register specific",t=>{
 const x=setup(t);
 assert.equal(x.checkpoints.head().hash,genesis("v201-test"));
 assert.equal(x.checkpoints.head().revision,0);
});
test("v215 cannot sign checkpoint without verified incident quarantine",t=>{
 const x=setup(t);
 assert.throws(()=>x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust),
  /requires unresolved signed incident quarantine/);
});
test("v215 dual independent Ed25519 witness checkpoint accepted after conflict",async t=>{
 const x=setup(t);await x.incident();
 const result=x.append();
 assert.equal(result.result.authorization,"DENY");
 assert.equal(result.result.witnesses,2);
 assert.equal(x.checkpoints.head().revision,1);
});
test("v215 full signed checkpoint audit matches separate retained latest pin",async t=>{
 const x=setup(t);await x.incident();x.append();
 assert.equal(x.checkpoints.audit(x.checkpoints.head(),x.signerTrust,x.statusTrust).checkpoints,1);
});
test("v215 a single independent checkpoint witness is insufficient",async t=>{
 const x=setup(t);await x.incident();
 const cp=x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust);
 assert.throws(()=>x.checkpoints.append(cp,x.signCheckpoint(cp,[0]),
  x.signerTrust,x.statusTrust,cp.previousCheckpoint),/two checkpoint signatures required/);
});
test("v215 duplicate signer identity cannot count as two witnesses",async t=>{
 const x=setup(t);await x.incident();
 const cp=x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust);
 assert.throws(()=>verifyCheckpoint(cp,x.signCheckpoint(cp,[0,0]),x.signerTrust),
  /duplicate or untrusted checkpoint witness/);
});
test("v215 reused public key across different witnesses is refused",async t=>{
 const x=setup(t);await x.incident();
 const cp=x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust);
 x.signerTrust.witnesses[1].publicKeyPem=x.signerTrust.witnesses[0].publicKeyPem;
 assert.throws(()=>verifyCheckpoint(cp,x.signCheckpoint(cp),x.signerTrust),
  /checkpoint witnesses reuse signing keys/);
});
test("v215 forged checkpoint digest binding invalidates signed attestations",async t=>{
 const x=setup(t);await x.incident();
 const cp=x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust);
 const sigs=x.signCheckpoint(cp);
 assert.throws(()=>verifyCheckpoint({...cp,incidentHash:"0".repeat(64)},sigs,x.signerTrust),
  /checkpoint signature mismatch/);
});
test("v215 stale external predecessor is rejected",async t=>{
 const x=setup(t);await x.incident();
 const cp=x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust);
 assert.throws(()=>x.checkpoints.append(cp,x.signCheckpoint(cp),x.signerTrust,
  x.statusTrust,"0".repeat(64)),/external predecessor mismatch/);
});
test("v215 same incident history cannot be checkpointed twice",async t=>{
 const x=setup(t);await x.incident();x.append();
 assert.throws(()=>x.checkpoints.candidate(x.checkpoints.head().hash,x.statusTrust),
  /no new incident history since prior checkpoint/);
});
test("v215 truncated checkpoint archive fails independently pinned head",async t=>{
 const x=setup(t);await x.incident();x.append();
 const pin=x.checkpoints.head();
 x.checkpoints.db.exec("DELETE FROM v215_checkpoints");
 assert.throws(()=>x.checkpoints.audit(pin,x.signerTrust,x.statusTrust),
  /externally pinned checkpoint rollback or replacement/);
});
test("v215 modified stored Ed25519 witness signature fails audit",async t=>{
 const x=setup(t);await x.incident();x.append();
 const pin=x.checkpoints.head();
 const row=x.checkpoints.db.prepare("SELECT signatures_json FROM v215_checkpoints").get();
 const sigs=JSON.parse(row.signatures_json);sigs[0].signature="!";
 x.checkpoints.db.prepare("UPDATE v215_checkpoints SET signatures_json=?")
  .run(JSON.stringify(sigs));
 assert.throws(()=>x.checkpoints.audit(pin,x.signerTrust,x.statusTrust),
  /invalid checkpoint signature encoding/);
});
test("v215 forged incident history invalidates signed checkpoint audit",async t=>{
 const x=setup(t);await x.incident();x.append();
 const pin=x.checkpoints.head();
 x.guard.db.prepare("UPDATE v214_incidents SET reason='SIGNED_STATUS_HISTORY_DIGEST_SPLIT'").run();
 assert.throws(()=>x.checkpoints.audit(pin,x.signerTrust,x.statusTrust),
  /incident reason not supported by signed evidence/);
});
test("v215 removal of quarantine is detected despite valid signed checkpoint",async t=>{
 const x=setup(t);await x.incident();x.append();
 const pin=x.checkpoints.head();
 x.guard.db.exec("DELETE FROM v209_conflicts");
 assert.throws(()=>x.checkpoints.audit(pin,x.signerTrust,x.statusTrust),
  /incident quarantine record missing/);
});
test("v215 checkpoint cannot authorize remote replay or identity issuance",async t=>{
 const x=setup(t);await x.incident();const cp=x.append();
 assert.equal(cp.result.authorization,"DENY");
 assert.equal(x.journal.evidence(
  x.journal.db.prepare("SELECT publication_id FROM v212_attempts").get().publication_id,
  x.statusTrust).state,"UNCERTAIN");
 assert.equal(x.registry.state().status,"QUARANTINED");
});
