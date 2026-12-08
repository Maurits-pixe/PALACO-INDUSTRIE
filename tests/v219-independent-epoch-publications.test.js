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
test("v219 one independently signed receipt is locally recorded but not sufficient",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 const a=registry.receive(signed(w,issued.checkpoint),w.trust,p);
 assert.equal(a.authorization,"DENY");
 assert.equal(registry.state(p).status,"HOLD");
 assert.throws(()=>registry.audit(registry.head(p),w.trust,p),
  /two independent publication witnesses required/);
});
test("v219 two different independent signers prove same epoch checkpoint hash",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,p);
 registry.receive(signed(w,issued.checkpoint,1),w.trust,p);
 const r=registry.audit(registry.head(p),w.trust,p);
 assert.equal(r.witnesses,2);assert.equal(r.events,2);assert.equal(r.authorization,"DENY");
});
test("v219 signer keys cannot be checkpoint epoch witness signing keys",async t=>{
 const {x,issuer,issued,registry}=await ready(t),p=pins(x,issuer);
 assert.throws(()=>registry.receive(signed(x.first,issued.checkpoint),x.first.trust,p),
  /publication witness reuses checkpoint signer key/);
});
test("v219 forged receipt signature rejected before durable registration",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 const packet=signed(w,issued.checkpoint);packet.signature="!";
 assert.throws(()=>registry.receive(packet,w.trust,p),
  /invalid publication receipt signature encoding/);
 assert.equal(registry.state(p).sequence,0);
});
test("v219 duplicate independent receipt ID never accepted twice",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 const packet=signed(w,issued.checkpoint);
 registry.receive(packet,w.trust,p);
 assert.throws(()=>registry.receive(packet,w.trust,p),/publication ID already consumed/);
});
test("v219 same signer cannot publish two receipts for one revision",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint),w.trust,p);
 assert.throws(()=>registry.receive(signed(w,issued.checkpoint),w.trust,p),
  /same witness\/revision receipt replay/);
});
test("v219 signed contrary hash triggers permanent local quarantine",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 const packet=signed(w,issued.checkpoint,0,{checkpointHash:"f".repeat(64)});
 const result=registry.receive(packet,w.trust,p);
 assert.equal(result.verdict,"SIGNED_EPOCH_SPLIT_VIEW_QUARANTINED");
 assert.equal(registry.state(p).status,"QUARANTINED");
 assert.equal(registry.audit(registry.head(p),w.trust,p).verdict,
  "SIGNED_PUBLICATION_CONFLICT_QUARANTINED");
});
test("v219 conflicting epoch number also triggers durable quarantine",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 const packet=signed(w,issued.checkpoint,0,{epoch:issued.checkpoint.epoch+1});
 assert.equal(registry.receive(packet,w.trust,p).verdict,"SIGNED_EPOCH_SPLIT_VIEW_QUARANTINED");
});
test("v219 quarantine blocks future valid receipts after signed conflict",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0,{checkpointHash:"f".repeat(64)}),w.trust,p);
 assert.throws(()=>registry.receive(signed(w,issued.checkpoint,1),w.trust,p),
  /conflict quarantine persists/);
});
test("v219 archive verifies independent receipts across two epoch checkpoint generations",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,pins(x,issuer));
 registry.receive(signed(w,issued.checkpoint,1),w.trust,pins(x,issuer));
 x.append(x.prepare(x.second));const second=issue(x,issuer,x.second);
 const pin=pins(x,issuer);
 registry.receive(signed(w,second.checkpoint,0),w.trust,pin);
 registry.receive(signed(w,second.checkpoint,1),w.trust,pin);
 assert.equal(registry.audit(registry.head(pin),w.trust,pin).events,4);
});
test("v219 truncated signed receipt history fails independent external pin",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,p);
 registry.receive(signed(w,issued.checkpoint,1),w.trust,p);
 const anchor=registry.head(p);
 registry.db.exec("DELETE FROM v219_events WHERE sequence=2");
 assert.throws(()=>registry.audit(anchor,w.trust,p),
  /orphaned historical receipt|externally pinned publication history rollback or replacement/);
});
test("v219 modified archived Ed25519 receipt signature is rejected during audit",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,p);
 registry.receive(signed(w,issued.checkpoint,1),w.trust,p);
 const anchor=registry.head(p),row=registry.db.prepare(
  "SELECT packet_json FROM v219_events WHERE sequence=1").get();
 const tampered=JSON.parse(row.packet_json);tampered.signature="!";
 registry.db.prepare("UPDATE v219_events SET packet_json=? WHERE sequence=1").run(
  JSON.stringify(tampered));
 assert.throws(()=>registry.audit(anchor,w.trust,p),
  /invalid publication receipt signature encoding/);
});
test("v219 deletion of local receipt index fails historical continuity verification",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,p);
 registry.receive(signed(w,issued.checkpoint,1),w.trust,p);
 const anchor=registry.head(p);
 registry.db.exec("DELETE FROM v219_receipts WHERE witness_id='R1'");
 assert.throws(()=>registry.audit(anchor,w.trust,p),
  /historical signed receipt archive altered/);
});
test("v219 removal of quarantine fails signed conflict replay",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0,{checkpointHash:"f".repeat(64)}),w.trust,p);
 const anchor=registry.head(p);
 registry.db.exec("DELETE FROM v219_quarantine");
 assert.throws(()=>registry.audit(anchor,w.trust,p),/signed conflict quarantine missing/);
});
test("v219 independent publication does not clear v214 quarantine or v212 uncertainty",async t=>{
 const {x,issuer,issued,registry,w}=await ready(t),p=pins(x,issuer);
 registry.receive(signed(w,issued.checkpoint,0),w.trust,p);
 registry.receive(signed(w,issued.checkpoint,1),w.trust,p);
 assert.equal(registry.audit(registry.head(p),w.trust,p).authorization,"DENY");
 assert.equal(x.registry.state().status,"QUARANTINED");
 assert.equal(x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
