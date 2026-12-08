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
const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v217-"));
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
test("v217 refuses unverified v216 trust before creating an epoch",t=>{
 const x=fixture(t);
 assert.throws(()=>x.epochs.candidate(x.first.trust,x.succession.state().head,
  x.checkpoints.head(),x.status.trust),/v216 first handover must be verified/);
});
test("v217 base epoch binds the original v216 incoming roster to signed v215 head",async t=>{
 const x=fixture(t);await x.initialize();const p=x.prepare(x.first),r=x.append(p);
 assert.equal(r.epoch,1);assert.equal(r.authorization,"DENY");
 assert.equal(x.audit().epochs,1);
});
test("v217 second generation requires outgoing and incoming dual signatures",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second),r=x.append(p);
 assert.equal(r.epoch,2);assert.equal(x.audit().epochs,2);
});
test("v217 third generation succeeds with historical per-epoch signer replay",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 x.append(x.prepare(x.second));x.append(x.prepare(x.third));
 assert.equal(x.audit().epochs,3);
 assert.equal(x.registry.state().status,"QUARANTINED");
});
test("v217 one outgoing signer cannot authorize new epoch",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second);p.outgoing=p.outgoing.slice(0,1);
 assert.throws(()=>x.append(p),/two outgoing witnesses required/);
});
test("v217 one incoming signer cannot authorize new epoch",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second);p.incoming=p.incoming.slice(0,1);
 assert.throws(()=>x.append(p),/two incoming witnesses required/);
});
test("v217 repeated old witness name is forbidden in third generation",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 x.append(x.prepare(x.second));
 x.third.trust.witnesses[1].id=x.first.trust.witnesses[1].id;
 const p=x.prepare(x.third);
 assert.throws(()=>x.append(p),/retired witness identity or key reuse/);
});
test("v217 retired old signing material cannot return in third generation",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 x.append(x.prepare(x.second));
 x.third.trust.witnesses[1].publicKeyPem=x.first.trust.witnesses[1].publicKeyPem;
 const p=x.prepare(x.third);
 assert.throws(()=>x.append(p),/retired witness identity or key reuse/);
});
test("v217 altered new epoch checkpoint digest invalidates signatures",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second);
 p.candidate={...p.candidate,epoch:{...p.candidate.epoch,checkpointHash:"0".repeat(64)}};
 assert.throws(()=>x.append(p),/stale epoch transition or checkpoint pin/);
});
test("v217 forged old-roster handover signature is rejected",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second);p.outgoing[0].signature="!";
 assert.throws(()=>x.append(p),/invalid outgoing signature encoding/);
});
test("v217 stale external epoch predecessor is refused",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const p=x.prepare(x.second);p.previous={...p.previous,hash:"0".repeat(64)};
 assert.throws(()=>x.append(p),/independent epoch predecessor mismatch/);
});
test("v217 removing an epoch is detected by independently retained latest head",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 x.append(x.prepare(x.second));
 const anchor=x.epochs._replay(x.epochs._base(x.succession.state().head,
  x.checkpoints.head(),x.status.trust)).head;
 x.epochs.db.exec("DELETE FROM v217_epochs WHERE epoch=2");
 assert.throws(()=>x.epochs.audit(anchor,x.succession.state().head,
  x.checkpoints.head(),x.status.trust),/externally pinned epoch history rollback or replacement/);
});
test("v217 stored epoch signature mutation is rejected by historical replay",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const anchor=x.epochs._replay(x.epochs._base(x.succession.state().head,
  x.checkpoints.head(),x.status.trust)).head;
 const sigs=JSON.parse(x.epochs.db.prepare(
  "SELECT epoch_signatures FROM v217_epochs WHERE epoch=1").get().epoch_signatures);
 sigs[0].signature="!";
 x.epochs.db.prepare("UPDATE v217_epochs SET epoch_signatures=? WHERE epoch=1")
  .run(JSON.stringify(sigs));
 assert.throws(()=>x.epochs.audit(anchor,x.succession.state().head,
  x.checkpoints.head(),x.status.trust),/invalid epoch signature encoding/);
});
test("v217 changing original v215 signed checkpoint fails downstream audit",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const anchor=x.epochs._replay(x.epochs._base(x.succession.state().head,
  x.checkpoints.head(),x.status.trust)).head,cpPin=x.checkpoints.head();
 x.checkpoints.db.exec("DELETE FROM v215_checkpoints");
 assert.throws(()=>x.epochs.audit(anchor,x.succession.state().head,
  cpPin,x.status.trust),/checkpoint bound to succession changed|externally pinned checkpoint rollback/);
});
test("v217 does not release quarantine or retry uncertain outbound publication",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 x.append(x.prepare(x.second));
 assert.equal(x.audit().authorization,"DENY");
 assert.equal(x.registry.state().status,"QUARANTINED");
 assert.equal(x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
