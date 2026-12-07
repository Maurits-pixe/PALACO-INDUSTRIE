"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const path=require("node:path"),fs=require("node:fs"),os=require("node:os"),https=require("node:https");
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
const {RemoteStatusInquiry,statusBytes,inquiryTransport}=require("../security/v213-remote-status-inquiry");
const tmp=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v213-"));
test.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
function cert(name){
 const crt=path.join(tmp,name+".crt"),key=path.join(tmp,name+".key");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes",
  "-keyout",key,"-out",crt,"-days","1","-subj","/CN=localhost",
  "-addext","subjectAltName=DNS:localhost"],{stdio:"ignore"});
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
 const journal=new WitnessDeliveryJournal(registry),inquiry=new RemoteStatusInquiry(journal);
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head=registry.archive.head(),config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,spkiSha256:pin,witnessId:"W0",
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 const publicationId="status-pub-"+(++count);
 journal.stage(config,head,publicationId);
 const row=journal.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
 function envelope(challenge,status="FOUND_CLAIM",extra={}){
  const s={domain:"PALACO-INDUSTRIE/v213/status-inquiry/1",
   witnessId:"W0",publicationId,challenge,requestHash:row.request_hash,
   status,receiptDigest:status==="FOUND_CLAIM"?"a".repeat(64):null,authorization:"DENY",...extra};
  return {status:s,signature:sign(null,statusBytes(s),keys[0].privateKey).toString("base64")};
 }
 const send=p=>async()=>JSON.stringify(p);
 return {q,broker,registry,journal,inquiry,trust,head,config,publicationId,row,envelope,send,keys};
}
test("v213 authentic FOUND status never authorizes or upgrades the outbound journal",async t=>{
 const x=setup(t),challenge="c"+(++count),p=x.envelope(challenge);
 const result=await x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(p));
 assert.equal(result.status,"FOUND_CLAIM");
 assert.equal(result.authorization,"DENY");
 assert.equal(x.journal.evidence(x.publicationId,x.trust).state,"UNCERTAIN");
});
test("v213 authentic NOT_FOUND still cannot imply permission to retry",async t=>{
 const x=setup(t),challenge="c"+(++count),p=x.envelope(challenge,"NOT_FOUND_CLAIM");
 const r=await x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(p));
 assert.equal(r.status,"NOT_FOUND_CLAIM");
 assert.throws(()=>x.journal.stage(x.config,x.head,x.publicationId),/already consumed/);
});
test("v213 unknown status remains evidence only",async t=>{
 const x=setup(t),challenge="c"+(++count);
 assert.equal((await x.inquiry.inquire(x.config,x.publicationId,challenge,
  x.trust,x.send(x.envelope(challenge,"UNKNOWN_CLAIM")))).status,"UNKNOWN_CLAIM");
});
test("v213 authentic status history is auditable after re-opening facade",async t=>{
 const x=setup(t),challenge="c"+(++count);
 await x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(x.envelope(challenge)));
 const fresh=new RemoteStatusInquiry(new WitnessDeliveryJournal(
  new WitnessPublicationRegistry(new ReviewArchive(x.broker,"v201-test"))));
 assert.equal(fresh.audit(challenge,x.trust).verdict,"SIGNED_STATUS_ARCHIVE_VERIFIED_ONLY");
});
test("v213 exact challenge is single-use across network failures",async t=>{
 const x=setup(t),challenge="c"+(++count);
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,
  async()=>{throw Error("transport lost");}),/transport lost/);
 assert.equal(x.inquiry.audit(challenge,x.trust).verdict,"STATUS_INQUIRY_INDETERMINATE");
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,
  x.send(x.envelope(challenge))),/UNIQUE constraint failed/);
});
test("v213 rejects forged witness status signature",async t=>{
 const x=setup(t),challenge="c"+(++count),p=x.envelope(challenge);
 p.signature=x.envelope("other-challenge").signature;
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(p)),
  /status signature invalid/);
 assert.equal(x.inquiry.audit(challenge,x.trust).verdict,"STATUS_INQUIRY_INDETERMINATE");
});
test("v213 rejects replayed status with another challenge",async t=>{
 const x=setup(t),challenge="c"+(++count);
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,
  x.send(x.envelope("old-challenge"))),/status response binding mismatch/);
});
test("v213 refuses response tied to another outbound request hash",async t=>{
 const x=setup(t),challenge="c"+(++count);
 const p=x.envelope(challenge,"FOUND_CLAIM",{requestHash:"f".repeat(64)});
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(p)),
  /status response binding mismatch/);
});
test("v213 signed NOT_FOUND cannot smuggle a receipt digest",async t=>{
 const x=setup(t),challenge="c"+(++count),p=x.envelope(challenge,"NOT_FOUND_CLAIM");
 p.status.receiptDigest="a".repeat(64);
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(p)),
  /unexpected missing-state receipt/);
});
test("v213 persisted status mutation fails full audit",async t=>{
 const x=setup(t),challenge="c"+(++count);
 await x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,x.send(x.envelope(challenge)));
 x.inquiry.db.prepare("UPDATE v213_inquiries SET status='NOT_FOUND_CLAIM'").run();
 assert.throws(()=>x.inquiry.audit(challenge,x.trust),/stored status altered/);
});
test("v213 quarantine disallows status query before networking",async t=>{
 const x=setup(t),challenge="c"+(++count);x.registry.state=()=>({status:"QUARANTINED"});
 let called=false;
 await assert.rejects(x.inquiry.inquire(x.config,x.publicationId,challenge,x.trust,
  async()=>{called=true;return "";}),/split-view quarantine persists/);
 assert.equal(called,false);
});
test("v213 unrecognized publication target is refused",async t=>{
 const x=setup(t),challenge="c"+(++count);
 await assert.rejects(x.inquiry.inquire(x.config,"unknown-publication",challenge,x.trust,
  x.send(x.envelope(challenge))),/unrecognized remote inquiry target/);
});
test("v213 genuine loopback mTLS read-only inquiry validates a signed claim",async t=>{
 const x=setup(t),challenge="c"+(++count),p=x.envelope(challenge);
 const server=https.createServer({key:tlsCert.key,cert:tlsCert.cert,
  ca:clientCert.cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
  assert.equal(req.method,"POST");
  assert.equal(req.url,"/v1/witness/status");
  assert.equal(req.client.authorized,true);
  req.resume();res.writeHead(200,{"content-type":"application/json"});
  res.end(JSON.stringify(p));
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const config={...x.config,url:`https://localhost:${server.address().port}/v1/witness/publish`};
 const result=await x.inquiry.inquire(config,x.publicationId,challenge,x.trust);
 assert.equal(result.status,"FOUND_CLAIM");
});
test("v213 mTLS status endpoint denies incorrect server SPKI",async t=>{
 const x=setup(t),server=https.createServer({key:tlsCert.key,cert:tlsCert.cert,
  ca:clientCert.cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
  req.resume();res.writeHead(200,{"content-type":"application/json"});res.end("{}");
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const config={...x.config,url:`https://localhost:${server.address().port}/v1/witness/publish`,
  spkiSha256:"0".repeat(64)};
 await assert.rejects(inquiryTransport(config,Buffer.from("{}")),
  /status TLS SPKI pin mismatch/);
});
