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
const {WitnessSuccession,transitionBytes,verifyHandover,rosterDigest}=
 require("../security/v216-witness-succession");
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v216-"));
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
function generateTrust(prefix){
 const privateKeys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 return {privateKeys,trust:{witnesses:privateKeys.map((k,i)=>({id:prefix+i,
   publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))}};
}
function receipts(bytes,group,selected=[0,1]){
 return selected.map(i=>({witnessId:group.trust.witnesses[i].id,
  signature:sign(null,bytes,group.privateKeys[i].privateKey).toString("base64")}));
}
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
 const status=generateTrust("W"),old=generateTrust("C"),fresh=generateTrust("N");
 const successor=new WitnessSuccession(checkpoints,old.trust);
 const config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,spkiSha256:pin,witnessId:"W0",
  clientCertificatePem:clientCert.cert,clientPrivateKeyPem:clientCert.key};
 const publicationId="rotate-pub-"+(++serial),head=registry.archive.head();
 journal.stage(config,head,publicationId);
 const row=journal.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
 function packet(challenge,claimed){
  const payload={domain:"PALACO-INDUSTRIE/v213/status-inquiry/1",
   witnessId:"W0",publicationId,challenge,requestHash:row.request_hash,status:claimed,
   receiptDigest:claimed==="FOUND_CLAIM"?"a".repeat(64):null,authorization:"DENY"};
  return {status:payload,signature:sign(null,statusBytes(payload),
    status.privateKeys[0].privateKey).toString("base64")};
 }
 async function makeCheckpoint(){
  const query=(challenge,claimed)=>guard.inquire(config,publicationId,challenge,
   status.trust,async()=>JSON.stringify(packet(challenge,claimed)));
  await query("first-"+(++serial),"FOUND_CLAIM");
  await assert.rejects(query("second-"+(++serial),"NOT_FOUND_CLAIM"),/quarantined/);
  const previous=checkpoints.head(),cp=checkpoints.candidate(previous.hash,status.trust);
  checkpoints.append(cp,receipts(checkpointBytes(cp),old),old.trust,status.trust,previous.hash);
 }
 function prepare(){
  const prior=successor.state().head,checkpointPin=checkpoints.head();
  const transition=successor.candidate(fresh.trust,prior,checkpointPin,status.trust);
  const message=transitionBytes(transition);
  return {prior,checkpointPin,transition,oldSigs:receipts(message,old),
   newSigs:receipts(message,fresh)};
 }
 function append(p){
  return successor.append(p.transition,p.oldSigs,p.newSigs,fresh.trust,
   p.prior,p.checkpointPin,status.trust);
 }
 return {q,broker,registry,journal,checkpoints,status,old,fresh,successor,
  makeCheckpoint,prepare,append};
}
test("v216 refuses handover before incident checkpoint exists",t=>{
 const x=setup(t);
 assert.throws(()=>x.successor.candidate(x.fresh.trust,x.successor.state().head,
  x.checkpoints.head(),x.status.trust),/external checkpoint pin mismatch/);
});
test("v216 four Ed25519 signatures authenticate old and new witness rosters",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 const r=x.append(p);
 assert.equal(r.authorization,"DENY");
 assert.equal(r.revision,1);
});
test("v216 successor history replays against two separately pinned heads",async t=>{
 const x=setup(t);await x.makeCheckpoint();x.append(x.prepare());
 const head=x.successor.state().head;
 assert.equal(x.successor.audit(head,x.checkpoints.head(),x.status.trust).rotations,1);
});
test("v216 outgoing quorum of one is rejected",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 assert.throws(()=>x.successor.append(p.transition,p.oldSigs.slice(0,1),
  p.newSigs,x.fresh.trust,p.prior,p.checkpointPin,x.status.trust),
  /two separate outgoing signatures required/);
});
test("v216 incoming quorum of one is rejected",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 assert.throws(()=>x.successor.append(p.transition,p.oldSigs,
  p.newSigs.slice(0,1),x.fresh.trust,p.prior,p.checkpointPin,x.status.trust),
  /two separate incoming signatures required/);
});
test("v216 duplicated incoming identity does not count twice",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 assert.throws(()=>verifyHandover(p.transition,p.oldSigs,
  [p.newSigs[0],p.newSigs[0]],x.old.trust,x.fresh.trust,new Set()),
  /duplicate or untrusted incoming witness/);
});
test("v216 rotated roster cannot reuse an old signing key",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 x.fresh.trust.witnesses[1].publicKeyPem=x.old.trust.witnesses[1].publicKeyPem;
 assert.throws(()=>x.append(p),/roster binding mismatch/);
});
test("v216 rotated roster cannot reuse an old witness ID",async t=>{
 const x=setup(t);await x.makeCheckpoint();
 x.fresh.trust.witnesses[0].id=x.old.trust.witnesses[0].id;
 const p=x.prepare();
 assert.throws(()=>x.append(p),/rotated witness identity or retired key reused/);
});
test("v216 modified checkpoint hash rejects four otherwise valid signatures",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 assert.throws(()=>verifyHandover({...p.transition,checkpointHash:"0".repeat(64)},
  p.oldSigs,p.newSigs,x.old.trust,x.fresh.trust,new Set()),
  /invalid outgoing rotation signature/);
});
test("v216 changed predecessor hash prevents stale rotation append",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();
 assert.throws(()=>x.successor.append(p.transition,p.oldSigs,p.newSigs,
  x.fresh.trust,{...p.prior,hash:"0".repeat(64)},p.checkpointPin,x.status.trust),
  /external succession predecessor mismatch/);
});
test("v216 one incident checkpoint cannot be handed over twice",async t=>{
 const x=setup(t);await x.makeCheckpoint();const p=x.prepare();x.append(p);
 assert.throws(()=>x.append(p),/further rotation requires per-epoch checkpoint trust integration/);
});
test("v216 deleting the historical rotation fails externally pinned audit",async t=>{
 const x=setup(t);await x.makeCheckpoint();x.append(x.prepare());
 const anchor=x.successor.state().head;
 x.successor.db.exec("DELETE FROM v216_rotations");
 assert.throws(()=>x.successor.audit(anchor,x.checkpoints.head(),x.status.trust),
  /externally pinned succession rollback or replacement/);
});
test("v216 modified persisted old signature is detected during replay",async t=>{
 const x=setup(t);await x.makeCheckpoint();x.append(x.prepare());
 const anchor=x.successor.state().head;
 const old=JSON.parse(x.successor.db.prepare("SELECT old_receipts_json FROM v216_rotations").get().old_receipts_json);
 old[0].signature="!";
 x.successor.db.prepare("UPDATE v216_rotations SET old_receipts_json=?").run(JSON.stringify(old));
 assert.throws(()=>x.successor.audit(anchor,x.checkpoints.head(),x.status.trust),
  /invalid rotation signature encoding/);
});
test("v216 truncated v215 incident checkpoint breaks handover audit",async t=>{
 const x=setup(t);await x.makeCheckpoint();x.append(x.prepare());
 const anchor=x.successor.state().head,cp=x.checkpoints.head();
 x.checkpoints.db.exec("DELETE FROM v215_checkpoints");
 assert.throws(()=>x.successor.audit(anchor,cp,x.status.trust),
  /checkpoint bound to succession changed|externally pinned checkpoint rollback/);
});
test("v216 witness roster hash changes upon key succession",t=>{
 const a=generateTrust("A"),b=generateTrust("B");
 assert.notEqual(rosterDigest(a.trust),rosterDigest(b.trust));
});
test("v216 signed succession never releases incident quarantine",async t=>{
 const x=setup(t);await x.makeCheckpoint();x.append(x.prepare());
 assert.equal(x.registry.state().status,"QUARANTINED");
 assert.equal(x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
 assert.equal(x.successor.audit(x.successor.state().head,x.checkpoints.head(),x.status.trust).authorization,"DENY");
});
