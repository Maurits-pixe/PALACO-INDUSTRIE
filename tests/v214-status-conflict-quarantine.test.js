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
const {WitnessPublicationRegistry,receiptBytes,DOMAIN:RECEIPT_DOMAIN}=
 require("../security/v209-witness-publication");
const {WitnessDeliveryJournal}=require("../security/v212-witness-delivery-journal");
const {RemoteStatusInquiry,statusBytes}=require("../security/v213-remote-status-inquiry");
const {RemoteConflictQuarantine}=require("../security/v214-status-conflict-quarantine");
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v214-"));
test.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
function cert(name){
 const crt=path.join(tmp,name+".crt"),key=path.join(tmp,name+".key");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-keyout",key,
  "-out",crt,"-days","1","-subj","/CN=localhost","-addext","subjectAltName=DNS:localhost"],
 {stdio:"ignore"});
 return {cert:fs.readFileSync(crt,"utf8"),key:fs.readFileSync(key,"utf8")};
}
const tlsCert=cert("server"),clientCert=cert("client");
const pin=createHash("sha256").update(new X509Certificate(tlsCert.cert).publicKey.export({
 type:"spki",format:"der"})).digest("hex");
let count=0;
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
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head=registry.archive.head(),config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,spkiSha256:pin,witnessId:"W0",
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 const publicationId="conflict-pub-"+(++count);
 journal.stage(config,head,publicationId);
 const row=journal.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
 const digest="a".repeat(64),otherDigest="b".repeat(64);
 const challenge=()=>"c"+(++count);
 function status(c,state="FOUND_CLAIM",receiptDigest=digest){
  const payload={domain:"PALACO-INDUSTRIE/v213/status-inquiry/1",
   witnessId:"W0",publicationId,challenge:c,requestHash:row.request_hash,
   status:state,receiptDigest:state==="FOUND_CLAIM"?receiptDigest:null,authorization:"DENY"};
  return {status:payload,signature:sign(null,statusBytes(payload),keys[0].privateKey).toString("base64")};
 }
 function receipt(){
  const r={domain:RECEIPT_DOMAIN,registerId:head.registerId,witnessId:"W0",
   sequence:head.sequence,digest:head.digest,publicationId};
  return {receipt:r,signature:sign(null,receiptBytes(r),keys[0].privateKey).toString("base64")};
 }
 const send=p=>async()=>JSON.stringify(p);
 return {q,broker,registry,journal,inquiry,guard,head,config,trust,status,
  receipt,send,challenge,publicationId,digest,otherDigest};
}
test("v214 benign signed status accepted without quarantine",async t=>{
 const x=setup(t),c=x.challenge(),r=await x.guard.inquire(x.config,x.publicationId,c,
  x.trust,x.send(x.status(c)));
 assert.equal(r.status,"FOUND_CLAIM");
 assert.equal(x.registry.state().status,"HOLD");
 assert.equal(x.guard.head().sequence,0);
});
test("v214 conflicting FOUND then NOT_FOUND signed statuses create quarantine",async t=>{
 const x=setup(t),first=x.challenge(),second=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,first,x.trust,x.send(x.status(first)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,second,x.trust,
  x.send(x.status(second,"NOT_FOUND_CLAIM"))),/signed status conflict quarantined/);
 assert.equal(x.registry.state().status,"QUARANTINED");
 assert.equal(x.guard.head().sequence,1);
});
test("v214 two different FOUND digests yield durable quarantine",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"FOUND_CLAIM",x.otherDigest))),/quarantined/);
 assert.equal(x.registry.state().reason,"SIGNED_STATUS_HISTORY_DIGEST_SPLIT");
});
test("v214 two equal FOUND digests do not create an incident",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await x.guard.inquire(x.config,x.publicationId,b,x.trust,x.send(x.status(b)));
 assert.equal(x.guard.head().sequence,0);
});
test("v214 UNKNOWN then FOUND is not a conflict without contradictory evidence",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,
  x.send(x.status(a,"UNKNOWN_CLAIM")));
 await x.guard.inquire(x.config,x.publicationId,b,x.trust,x.send(x.status(b)));
 assert.equal(x.registry.state().status,"HOLD");
});
test("v214 local signed receipt vs signed NOT_FOUND triggers quarantine",async t=>{
 const x=setup(t),p=x.receipt(),c=x.challenge();
 x.registry.receive(p,x.trust);
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,c,x.trust,
  x.send(x.status(c,"NOT_FOUND_CLAIM"))),/quarantined/);
 assert.equal(x.registry.state().reason,"SIGNED_STATUS_DENIES_LOCAL_RECEIPT");
});
test("v214 signed FOUND with wrong local receipt digest creates incident",async t=>{
 const x=setup(t),p=x.receipt(),c=x.challenge();
 x.registry.receive(p,x.trust);
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,c,x.trust,
  x.send(x.status(c,"FOUND_CLAIM",x.otherDigest))),/quarantined/);
 assert.equal(x.registry.state().reason,"SIGNED_STATUS_RECEIPT_DIGEST_SPLIT");
});
test("v214 forged status signature never creates an incident",async t=>{
 const x=setup(t),c=x.challenge(),p=x.status(c);
 p.signature=x.status("different-challenge").signature;
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,c,x.trust,
  x.send(p)),/status signature invalid/);
 assert.equal(x.guard.head().sequence,0);
 assert.equal(x.registry.state().status,"HOLD");
});
test("v214 conflict chain is audited against independently retained head",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 const anchor=x.guard.head();
 assert.equal(x.guard.audit(anchor,x.trust).incidents,1);
 assert.equal(x.guard.audit(anchor,x.trust).authorization,"DENY");
});
test("v214 deleting archived incident fails external head audit",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 const anchor=x.guard.head();
 x.guard.db.exec("DELETE FROM v214_incidents");
 assert.throws(()=>x.guard.audit(anchor,x.trust),/independent incident head mismatch/);
});
test("v214 modifying incident reasons fails evidence revalidation",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 const anchor=x.guard.head();
 x.guard.db.prepare("UPDATE v214_incidents SET reason='SIGNED_STATUS_HISTORY_DIGEST_SPLIT'").run();
 assert.throws(()=>x.guard.audit(anchor,x.trust),/incident reason not supported/);
});
test("v214 forged archived status signatures fail incident audit",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 const anchor=x.guard.head();
 const old=JSON.parse(x.guard.db.prepare("SELECT old_proof FROM v214_incidents").get().old_proof);
 old.signature="!";
 x.guard.db.prepare("UPDATE v214_incidents SET old_proof=?").run(JSON.stringify(old));
 assert.throws(()=>x.guard.audit(anchor,x.trust),/status signature encoding/);
});
test("v214 quarantine persists across new facades and bars all inquiries",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 const newGuard=new RemoteConflictQuarantine(new RemoteStatusInquiry(new WitnessDeliveryJournal(
  new WitnessPublicationRegistry(new ReviewArchive(x.broker,"v201-test")))));
 assert.equal(newGuard.registry.state().status,"QUARANTINED");
 let requested=false;
 await assert.rejects(newGuard.inquire(x.config,x.publicationId,x.challenge(),
  x.trust,async()=>{requested=true;return "";}),/quarantine persists/);
 assert.equal(requested,false);
});
test("v214 signed incident detection never changes original v212 outbound state",async t=>{
 const x=setup(t),a=x.challenge(),b=x.challenge();
 await x.guard.inquire(x.config,x.publicationId,a,x.trust,x.send(x.status(a)));
 await assert.rejects(x.guard.inquire(x.config,x.publicationId,b,x.trust,
  x.send(x.status(b,"NOT_FOUND_CLAIM"))),/quarantined/);
 assert.equal(x.guard.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
 assert.throws(()=>x.journal.stage(x.config,x.head,x.publicationId),/quarantine persists/);
});
