"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const path=require("node:path"),fs=require("node:fs"),os=require("node:os");
const {execFileSync}=require("node:child_process");
const {generateKeyPairSync,sign,createHash}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {RecoveryBroker}=require("../security/v206-broker-recovery");
const {ReviewArchive}=require("../security/v208-adjudication-archive");
const {WitnessPublicationRegistry,receiptBytes,DOMAIN:RECEIPT_DOMAIN}=
 require("../security/v209-witness-publication");
const {acknowledgementBytes,publishMutual}=require("../security/v211-mutual-tls-witness");
const {WitnessDeliveryJournal}=require("../security/v212-witness-delivery-journal");
const tlsDir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v212-"));
test.after(()=>fs.rmSync(tlsDir,{recursive:true,force:true}));
const certFile=path.join(tlsDir,"client.crt"),keyFile=path.join(tlsDir,"client.key");
execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes",
 "-keyout",keyFile,"-out",certFile,"-days","1","-subj","/CN=palaco-v212"],{stdio:"ignore"});
const cert=fs.readFileSync(certFile,"utf8"),key=fs.readFileSync(keyFile,"utf8");
let serial=0;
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
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head=registry.archive.head(),config={url:"https://witness.example/v1/witness/publish",
  caPem:cert,spkiSha256:"f".repeat(64),witnessId:"W0",
  clientCertificatePem:cert,clientPrivateKeyPem:key};
 const envelope=(publicationId="attempt-"+(++serial),witness=0)=>{
  const receipt={domain:RECEIPT_DOMAIN,registerId:head.registerId,
   witnessId:"W"+witness,sequence:head.sequence,digest:head.digest,publicationId};
  const publication={receipt,signature:sign(null,receiptBytes(receipt),
   keys[witness].privateKey).toString("base64")};
  const ack={domain:"PALACO-INDUSTRIE/v211/remote-storage-ack/1",
   witnessId:"W"+witness,publicationId,receiptDigest:
    createHash("sha256").update(receiptBytes(receipt)).digest("hex"),
   storageId:"store-"+publicationId,status:"REMOTE_DURABLE_CLAIM",authorization:"DENY"};
  return {publication,ack,ackSignature:sign(null,acknowledgementBytes(ack),
   keys[witness].privateKey).toString("base64")};
 };
 const sender=p=>async()=>JSON.stringify(p);
 return {q,broker,registry,journal,keys,trust,head,config,envelope,sender};
}
test("v212 records a reserved outbound ID before transport and refuses replay",t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 assert.equal(x.journal.stage(x.config,x.head,id).authorization,"DENY");
 assert.throws(()=>x.journal.stage(x.config,x.head,id),/already consumed/);
});
test("v212 successful signed mutual publication results in local-evidence-only completion",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 const r=await x.journal.deliver(x.config,x.head,id,x.trust,x.sender(p));
 assert.equal(r.verdict,"LOCALLY_VERIFIED_SIGNED_CLAIM_ONLY");
 assert.equal(x.journal.evidence(id,x.trust).state,"LOCAL_VERIFIED");
});
test("v212 network failure leaves durable UNCERTAIN without automatic resend",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;let calls=0;
 await assert.rejects(x.journal.deliver(x.config,x.head,id,x.trust,
  async()=>{calls++;throw Error("broken pipe");}),/broken pipe/);
 assert.equal(calls,1);
 assert.equal(x.journal.evidence(id,x.trust).verdict,"OUTBOUND_DELIVERY_INDETERMINATE");
 await assert.rejects(x.journal.deliver(x.config,x.head,id,x.trust,x.sender(p)),/already consumed/);
 assert.equal(calls,1);
});
test("v212 uncertainty is retained after reopening journal wrapper",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 x.journal.stage(x.config,x.head,id);
 const fresh=new WitnessDeliveryJournal(new WitnessPublicationRegistry(new ReviewArchive(x.broker,"v201-test")));
 assert.equal(fresh.evidence(id,x.trust).verdict,"OUTBOUND_DELIVERY_INDETERMINATE");
 assert.throws(()=>fresh.stage(x.config,x.head,id),/already consumed/);
});
test("v212 detects crash boundary after receipt but before acknowledgement",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 x.journal.stage(x.config,x.head,id);
 x.registry.receive(p.publication,x.trust);
 const r=x.journal.evidence(id,x.trust);
 assert.equal(r.verdict,"PARTIAL_LOCAL_RECEIPT_ONLY");
 assert.equal(x.journal.reconcileLocal(id,x.trust).verdict,"PARTIAL_LOCAL_RECEIPT_ONLY");
 assert.equal(x.journal.evidence(id,x.trust).state,"UNCERTAIN");
});
test("v212 reconciles a fully signed local claim without reissuing the network request",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 x.journal.stage(x.config,x.head,id);
 await publishMutual(x.config,x.head,id,x.trust,x.registry,x.sender(p));
 const r=x.journal.reconcileLocal(id,x.trust);
 assert.equal(r.verdict,"LOCALLY_VERIFIED_SIGNED_CLAIM_ONLY");
 assert.equal(x.journal.evidence(id,x.trust).state,"LOCAL_VERIFIED");
});
test("v212 wrong remote witness is rejected and outbound state remains UNCERTAIN",async t=>{
 const x=setup(t),p=x.envelope(undefined,1),id=p.ack.publicationId;
 await assert.rejects(x.journal.deliver(x.config,x.head,id,x.trust,x.sender(p)),
  /remote receipt does not match request/);
 assert.equal(x.journal.evidence(id,x.trust).state,"UNCERTAIN");
});
test("v212 unsigned or unknown receipt cannot resolve uncertainty",t=>{
 const x=setup(t),id="never-sent-"+(++serial);
 x.journal.stage(x.config,x.head,id);
 x.registry.db.prepare(`INSERT INTO v209_publications VALUES(?,?,?,?,?,?,?)`).run(
  id,"W0",x.head.sequence,x.head.digest,"f".repeat(64),
  JSON.stringify({domain:RECEIPT_DOMAIN,witnessId:"W0",publicationId:id,
   registerId:x.head.registerId,sequence:x.head.sequence,digest:x.head.digest}),"!");
 assert.throws(()=>x.journal.evidence(id,x.trust),/publication signature encoding/);
});
test("v212 journal hash mutation is denied against authentic retained receipt",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 await x.journal.deliver(x.config,x.head,id,x.trust,x.sender(p));
 x.registry.db.prepare("UPDATE v212_attempts SET request_hash=? WHERE publication_id=?")
  .run("0".repeat(64),id);
 assert.throws(()=>x.journal.evidence(id,x.trust),/outbound request digest mismatch/);
});
test("v212 completed journal rejects deletion of its local acknowledgement",async t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 await x.journal.deliver(x.config,x.head,id,x.trust,x.sender(p));
 x.registry.db.prepare("DELETE FROM v211_remote_acks WHERE publication_id=?").run(id);
 assert.throws(()=>x.journal.evidence(id,x.trust),/completed outbound claim archive missing/);
});
test("v212 quarantined publication registry cannot reserve an outbound ID",t=>{
 const x=setup(t);x.registry.state=()=>({status:"QUARANTINED"});
 assert.throws(()=>x.journal.stage(x.config,x.head,"quarantined"),/quarantine persists/);
});
test("v212 signed receipt with mismatching archive digest cannot be reconciled",t=>{
 const x=setup(t),p=x.envelope(),id=p.ack.publicationId;
 x.journal.stage(x.config,x.head,id);
 x.registry.db.prepare("UPDATE v212_attempts SET archive_digest=? WHERE publication_id=?")
  .run("0".repeat(64),id);
 x.registry.receive(p.publication,x.trust);
 assert.throws(()=>x.journal.evidence(id,x.trust),/outbound journal and durable receipt mismatch/);
});
test("v212 unknown outbound identifiers fail closed",t=>{
 const x=setup(t);
 assert.throws(()=>x.journal.evidence("unknown-outbound",x.trust),/unrecognized publication attempt/);
});
