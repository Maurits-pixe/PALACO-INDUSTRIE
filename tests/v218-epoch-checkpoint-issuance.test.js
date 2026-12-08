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
test("v218 cannot issue until a trusted v217 signer epoch exists",async t=>{
 const x=fixture(t),issuer=issuerSetup(x);
 assert.throws(()=>issuer.candidate(issuer.head(x.checkpoints.head()),x.epochs._replay(
  {trust:x.first.trust,head:x.succession.state().head}).head,
  x.succession.state().head,x.checkpoints.head(),x.status.trust),
  /v216 first handover must be verified/);
});
test("v218 signs a new incident checkpoint record under the active first epoch",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x),r=issue(x,issuer,x.first);
 assert.equal(r.result.revision,1);assert.equal(r.result.epoch,1);
 assert.equal(verify(x,issuer,issuer.head(r.p215)).checkpoints,1);
});
test("v218 second generation signs a newly issued checkpoint with new keys",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 x.append(x.prepare(x.second));const second=issue(x,issuer,x.second);
 assert.equal(second.result.revision,2);assert.equal(verify(x,issuer,issuer.head(second.p215)).checkpoints,2);
});
test("v218 three separately signed historical checkpoint generations replay",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 x.append(x.prepare(x.second));issue(x,issuer,x.second);
 x.append(x.prepare(x.third));issue(x,issuer,x.third);
 assert.equal(verify(x,issuer,issuer.head(x.checkpoints.head())).checkpoints,3);
});
test("v218 previously retired generation cannot sign current epoch",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 x.append(x.prepare(x.second));
 const p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 const prior=issuer.head(p215),candidate=issuer.candidate(prior,p217,p216,p215,x.status.trust);
 assert.throws(()=>issuer.append(candidate,signatures(issueBytes(candidate),x.first),
   prior,p217,p216,p215,x.status.trust),/duplicate or expired epoch signer/);
});
test("v218 duplicate signature from same witness cannot count as quorum",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x),p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 const prev=issuer.head(p215),cp=issuer.candidate(prev,p217,p216,p215,x.status.trust);
 const receipts=signatures(issueBytes(cp),x.first,[0,0]);
 assert.throws(()=>issuer.append(cp,receipts,prev,p217,p216,p215,x.status.trust),
  /duplicate or expired epoch signer/);
});
test("v218 cannot issue two different checkpoints in same witness epoch",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 const p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 assert.throws(()=>issuer.candidate(issuer.head(p215),p217,p216,p215,x.status.trust),
  /already issued a checkpoint/);
});
test("v218 stale predecessor prevents new checkpoint issuance",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x),p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 assert.throws(()=>issuer.candidate({revision:0,hash:"0".repeat(64)},
  p217,p216,p215,x.status.trust),/external epoch checkpoint predecessor mismatch/);
});
test("v218 malformed checkpoint digest invalidates the signed bytes",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x),p215=x.checkpoints.head(),p216=x.succession.state().head;
 const p217=x.epochs._replay(x.epochs._base(p216,p215,x.status.trust)).head;
 const cp=issuer.candidate(issuer.head(p215),p217,p216,p215,x.status.trust);
 const signaturesValid=signatures(issueBytes(cp),x.first);
 assert.throws(()=>verifySignatures({...cp,incidentHash:"0".repeat(64)},
  signaturesValid,x.first.trust),/invalid epoch checkpoint signature/);
});
test("v218 deleted checkpoint is detected by separately pinned head",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 const anchor=issuer.head(x.checkpoints.head());
 issuer.db.exec("DELETE FROM v218_checkpoints");
 assert.throws(()=>verify(x,issuer,anchor),/externally pinned epoch checkpoint rollback/);
});
test("v218 tampered historical signature is rejected after later key rotation",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 x.append(x.prepare(x.second));issue(x,issuer,x.second);
 const pin=issuer.head(x.checkpoints.head());
 issuer.db.prepare("UPDATE v218_checkpoints SET signatures_json='[]' WHERE revision=1").run();
 assert.throws(()=>verify(x,issuer,pin),/two epoch checkpoint signers required/);
});
test("v218 mutated historical epoch reference fails replay",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 const pin=issuer.head(x.checkpoints.head());
 const row=issuer.db.prepare("SELECT checkpoint_json FROM v218_checkpoints").get();
 const cp=JSON.parse(row.checkpoint_json);cp.epochHash="0".repeat(64);
 issuer.db.prepare("UPDATE v218_checkpoints SET checkpoint_json=?")
  .run(JSON.stringify(cp));
 assert.throws(()=>verify(x,issuer,pin),/historical epoch checkpoint lineage changed/);
});
test("v218 missing v215 signed checkpoint invalidates new checkpoint history",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 const pinned=issuer.head(x.checkpoints.head()),p215=x.checkpoints.head();
 const v216Pin=x.succession.state().head;
 const v217Pin=x.epochs._replay(x.epochs._base(v216Pin,p215,x.status.trust)).head;
 issuer.db.exec("DELETE FROM v215_checkpoints");
 assert.throws(()=>issuer.audit(pinned,v217Pin,v216Pin,p215,x.status.trust),
  /checkpoint bound to succession changed|externally pinned checkpoint rollback/);
});
test("v218 issuance never clears quarantine or retries outbound delivery",async t=>{
 const x=fixture(t);await x.initialize();x.append(x.prepare(x.first));
 const issuer=issuerSetup(x);issue(x,issuer,x.first);
 assert.equal(x.registry.state().status,"QUARANTINED");
 assert.equal(x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
 assert.equal(verify(x,issuer,issuer.head(x.checkpoints.head())).authorization,"DENY");
});
