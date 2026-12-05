"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const https=require("node:https"),path=require("node:path");
const {generateKeyPairSync,sign,createHash,X509Certificate}=require("node:crypto");
const {execFileSync}=require("node:child_process");
const {mkdtempSync,readFileSync,rmSync}=require("node:fs");
const {tmpdir}=require("node:os");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {ReviewArchive}=require("../security/v208-adjudication-archive");
const {WitnessPublicationRegistry,receiptBytes,DOMAIN:RECEIPT_DOMAIN}=
 require("../security/v209-witness-publication");
const {acknowledgementBytes,clientIdentity,publishMutual,mutualTransport,auditAcknowledgement}=
 require("../security/v211-mutual-tls-witness");
const dir=mkdtempSync(path.join(tmpdir(),"palaco-v211-"));
test.after(()=>rmSync(dir,{recursive:true,force:true}));
function cert(name){
 const key=path.join(dir,name+"-key.pem"),cert=path.join(dir,name+"-cert.pem");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes",
  "-keyout",key,"-out",cert,"-days","1","-subj","/CN=localhost",
  "-addext","subjectAltName=DNS:localhost"],{stdio:"ignore"});
 return {key:readFileSync(key,"utf8"),cert:readFileSync(cert,"utf8")};
}
const serverCert=cert("server"),clientCert=cert("client");
const serverPin=createHash("sha256").update(new X509Certificate(serverCert.cert)
 .publicKey.export({format:"der",type:"spki"})).digest("hex");
let serial=0;
function setup(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),broker=generateKeyPairSync("ed25519");
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:broker.privateKey.export({format:"pem",type:"pkcs8"}).toString()};
 const recovery=new RecoveryBroker(config);t.after(()=>recovery.close());
 const registry=new WitnessPublicationRegistry(new ReviewArchive(recovery,"v201-test"));
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head={registerId:"v201-test",sequence:0,digest:registry.archive.head().digest};
 const tls={url:"https://localhost:443/v1/witness/publish",witnessId:"W0",
  caPem:serverCert.cert,spkiSha256:serverPin,
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 function envelope(overrides={}){
  const publicationId=overrides.publicationId??"v211-"+(++serial);
  const witness=overrides.witness??0;
  const receipt={domain:RECEIPT_DOMAIN,registerId:head.registerId,
   witnessId:"W"+witness,sequence:head.sequence,digest:head.digest,publicationId};
  const publication={receipt,signature:sign(null,receiptBytes(receipt),
   keys[witness].privateKey).toString("base64")};
  const ack={domain:"PALACO-INDUSTRIE/v211/remote-storage-ack/1",
   witnessId:receipt.witnessId,publicationId,
   receiptDigest:createHash("sha256").update(receiptBytes(receipt)).digest("hex"),
   storageId:"storage-"+publicationId,status:"REMOTE_DURABLE_CLAIM",authorization:"DENY",
   ...overrides.ack};
  const ackSignature=sign(null,acknowledgementBytes(ack),keys[witness].privateKey).toString("base64");
  return {publication,ack,ackSignature};
 }
 const send=p=>async()=>JSON.stringify(p);
 return {q,registry,trust,head,tls,envelope,send,keys};
}
test("v211 verifies both Ed25519 signatures before persisting a remote durability claim",async t=>{
 const x=setup(t),p=x.envelope();
 const result=await publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p));
 assert.equal(result.authorization,"DENY");
 assert.equal(x.registry.db.prepare("SELECT count(*) AS n FROM v211_remote_acks").get().n,1);
});
test("v211 persisted remote acknowledgement is independently reaudited",async t=>{
 const x=setup(t),p=x.envelope();
 await publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p));
 assert.equal(auditAcknowledgement(x.registry,p.ack.publicationId,x.trust).authorization,"DENY");
});
test("v211 rejects forged remote acknowledgement signature without storing receipt",async t=>{
 const x=setup(t),p=x.envelope();p.ackSignature=x.envelope().ackSignature;
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p)),
   /invalid acknowledgement signature/);
 assert.equal(x.registry.state().publications,0);
});
test("v211 rejects signed but incorrect durable storage claim binding",async t=>{
 const x=setup(t),p=x.envelope({ack:{receiptDigest:"f".repeat(64)}});
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p)),
  /acknowledgement not bound to publication/);
});
test("v211 rejects a receipt signed by a different configured witness",async t=>{
 const x=setup(t),p=x.envelope({witness:1});
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p)),
  /remote receipt does not match request/);
});
test("v211 rejects reuse of a previously accepted publication",async t=>{
 const x=setup(t),p=x.envelope();
 await publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p));
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p)),
  /remote storage acknowledgement replay/);
});
test("v211 rejects modified durable storage row on later audit",async t=>{
 const x=setup(t),p=x.envelope();
 await publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p));
 x.registry.db.prepare("UPDATE v211_remote_acks SET storage_id='forged'").run();
 assert.throws(()=>auditAcknowledgement(x.registry,p.ack.publicationId,x.trust),
  /tampered stored acknowledgement ID/);
});
test("v211 rejects modified signed publication on later audit",async t=>{
 const x=setup(t),p=x.envelope();
 await publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,x.send(p));
 x.registry.db.prepare("UPDATE v209_publications SET digest=?").run("f".repeat(64));
 assert.throws(()=>auditAcknowledgement(x.registry,p.ack.publicationId,x.trust),
  /tampered locally retained publication/);
});
test("v211 rejects missing and mismatched client TLS credentials",t=>{
 const x=setup(t);
 assert.throws(()=>clientIdentity({...x.tls,clientPrivateKeyPem:""}),/malformed client mTLS identity/);
 assert.throws(()=>clientIdentity({...x.tls,clientPrivateKeyPem:serverCert.key}),
  /client TLS certificate\/key mismatch/);
});
test("v211 quarantine refuses sending before network access",async t=>{
 const x=setup(t);x.registry.state=()=>({status:"QUARANTINED"});
 const p=x.envelope();let calls=0;
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,
  async()=>{calls++;return JSON.stringify(p);}),/split-view quarantine persists/);
 assert.equal(calls,0);
});
test("v211 network transport errors do not claim remote durable storage",async t=>{
 const x=setup(t),p=x.envelope();
 await assert.rejects(publishMutual(x.tls,x.head,p.ack.publicationId,x.trust,x.registry,
  async()=>{throw new Error("network interrupted");}),/network interrupted/);
 assert.equal(x.registry.state().publications,0);
});
test("v211 genuine loopback mutual TLS handshake validates presented client certificate",async t=>{
 const x=setup(t),p=x.envelope();
 const server=https.createServer({key:serverCert.key,cert:serverCert.cert,
  ca:clientCert.cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
  assert.equal(req.client.authorized,true);
  assert.equal(req.socket.getPeerCertificate().subject.CN,"localhost");
  req.resume();res.writeHead(200,{"content-type":"application/json"});
  res.end(JSON.stringify(p));
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const tls={...x.tls,url:`https://localhost:${server.address().port}/v1/witness/publish`};
 const result=await publishMutual(tls,x.head,p.ack.publicationId,x.trust,x.registry);
 assert.equal(result.verdict,"SIGNED_REMOTE_DURABILITY_CLAIM_RECORDED_ONLY");
});
test("v211 mTLS peer rejects mismatched server SPKI after authorized client handshake",async t=>{
 const x=setup(t);
 const server=https.createServer({key:serverCert.key,cert:serverCert.cert,
  ca:clientCert.cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
  req.resume();res.writeHead(200,{"content-type":"application/json"});res.end("{}");
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const tls={...x.tls,spkiSha256:"0".repeat(64),
  url:`https://localhost:${server.address().port}/v1/witness/publish`};
 await assert.rejects(mutualTransport(tls,Buffer.from("{}")),/TLS SPKI pin mismatch/);
});
