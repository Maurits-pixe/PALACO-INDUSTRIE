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

const {EpochRecoveryCheckpoints,bytes:epochRecoveryBytes}=
 require("../security/v224-epoch-recovery-checkpoints");
async function setup224(t){
 const z=await context(t);recoverOne(z);
 const v=setup223(z);v.base.publish(v.base.make());
 v.append(v.prepare(v.second,v.base.wit));
 const writer=new EpochRecoveryCheckpoints(v.successor);
 function heads(){
  return {v223:v.successor.state().head,v222:v.base.check.head()};
 }
 function issue(g,signer=g,changed={}){
  const h=heads(),before=writer.head(h.v222);
  const cp=writer.candidate(before,h.v223,h.v222,z.w.trust,z.p);
  const signaturesFor=signatures(epochRecoveryBytes(cp),signer);
  const candidate={...cp,...changed};
  return writer.append(candidate,signaturesFor,before,h.v223,h.v222,z.w.trust,z.p);
 }
 function audit(external=writer.head(heads().v222)){
  const h=heads();
  return writer.audit(external,h.v223,h.v222,z.w.trust,z.p);
 }
 return {z,v,writer,heads,issue,audit};
}
test("v224 new generation 1 signs a separate recovery checkpoint",async t=>{
 const x=await setup224(t),r=x.issue(x.v.second);
 assert.equal(r.generation,1);
 assert.equal(r.authorization,"DENY");
 assert.equal(x.audit().checkpoints,1);
});
test("v224 second rotated generation signs a separate new recovery checkpoint",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 x.v.append(x.v.prepare(x.v.third,x.v.second));
 const r=x.issue(x.v.third);
 assert.equal(r.generation,2);
 assert.equal(x.audit().checkpoints,2);
});
test("v224 historical generation1 signatures replay after rotation",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 x.v.append(x.v.prepare(x.v.third,x.v.second));
 x.issue(x.v.third);
 const head=x.writer.head(x.heads().v222);
 assert.equal(x.audit(head).checkpoints,2);
});
test("v224 old signer cannot impersonate current generation",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 x.v.append(x.v.prepare(x.v.third,x.v.second));
 assert.throws(()=>x.issue(x.v.third,x.v.second),/untrusted or duplicate epoch checkpoint signer/);
});
test("v224 a single signer is insufficient for epoch checkpoint",async t=>{
 const x=await setup224(t),h=x.heads(),previous=x.writer.head(h.v222);
 const cp=x.writer.candidate(previous,h.v223,h.v222,x.z.w.trust,x.z.p);
 const receipts=signatures(epochRecoveryBytes(cp),x.v.second,[0]);
 assert.throws(()=>x.writer.append(cp,receipts,previous,h.v223,h.v222,x.z.w.trust,x.z.p),
  /two separate epoch checkpoint signatures required/);
});
test("v224 repeated signer identity never counts as two signatures",async t=>{
 const x=await setup224(t),h=x.heads(),previous=x.writer.head(h.v222);
 const cp=x.writer.candidate(previous,h.v223,h.v222,x.z.w.trust,x.z.p);
 const receipts=signatures(epochRecoveryBytes(cp),x.v.second,[0,0]);
 assert.throws(()=>x.writer.append(cp,receipts,previous,h.v223,h.v222,x.z.w.trust,x.z.p),
  /untrusted or duplicate epoch checkpoint signer/);
});
test("v224 duplicate checkpoint issuance in one generation is refused",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 assert.throws(()=>x.issue(x.v.second),/new witness generation required for next recovery checkpoint/);
});
test("v224 stale externally pinned v224 predecessor is refused",async t=>{
 const x=await setup224(t),h=x.heads();
 assert.throws(()=>x.writer.candidate({revision:0,hash:"0".repeat(64)},
  h.v223,h.v222,x.z.w.trust,x.z.p),/pinned v224 predecessor mismatch/);
});
test("v224 tampered signed recovery digest cannot be archived",async t=>{
 const x=await setup224(t),h=x.heads(),before=x.writer.head(h.v222);
 const cp=x.writer.candidate(before,h.v223,h.v222,x.z.w.trust,x.z.p);
 const signaturesFor=signatures(epochRecoveryBytes(cp),x.v.second);
 assert.throws(()=>x.writer.append({...cp,recoveryHash:"0".repeat(64)},
  signaturesFor,before,h.v223,h.v222,x.z.w.trust,x.z.p),
 /invalid epoch checkpoint signature/);
});
test("v224 deleted epoch checkpoint fails independent latest head pin",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 const pin=x.writer.head(x.heads().v222);
 x.writer.db.exec("DELETE FROM v224_checkpoints");
 assert.throws(()=>x.audit(pin),/externally pinned epoch recovery checkpoint rollback/);
});
test("v224 altered historical checkpoint Ed25519 signature fails replay",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 const pin=x.writer.head(x.heads().v222);
 x.writer.db.exec("UPDATE v224_checkpoints SET signatures_json='[]'");
 assert.throws(()=>x.audit(pin),/two separate epoch checkpoint signatures required/);
});
test("v224 historical generation reference tamper fails replay",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 const pin=x.writer.head(x.heads().v222);
 const cp=JSON.parse(x.writer.db.prepare(
  "SELECT checkpoint_json FROM v224_checkpoints").get().checkpoint_json);
 cp.transitionHash="0".repeat(64);
 x.writer.db.prepare("UPDATE v224_checkpoints SET checkpoint_json=?")
  .run(JSON.stringify(cp));
 assert.throws(()=>x.audit(pin),/historical epoch recovery checkpoint lineage invalid/);
});
test("v224 missing historical v223 attestation invalidates v224 checkpoint history",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 const pin=x.writer.head(x.heads().v222);
 x.writer.db.exec("DELETE FROM v223_attestations");
 assert.throws(()=>x.audit(pin),/missing historical generation attestation/);
});
test("v224 missing v221 signed recovery evidence invalidates historical verification",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 const pin=x.writer.head(x.heads().v222);
 x.writer.db.exec("DELETE FROM v221_recoveries");
 assert.throws(()=>x.audit(pin),/historical recovery checkpoint chain altered|externally pinned recovery rollback/);
});
test("v224 signed recovery checkpoints cannot clear original incident quarantine",async t=>{
 const x=await setup224(t);x.issue(x.v.second);
 assert.equal(x.audit().authorization,"DENY");
 assert.equal(x.z.x.registry.state().status,"QUARANTINED");
 assert.equal(x.z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});

test("v224 forbids backdated issuance after a successor generation already took over",async t=>{
 const x=await setup224(t);
 x.v.append(x.v.prepare(x.v.third,x.v.second));
 const heads=x.heads();
 assert.throws(()=>x.writer.candidate(x.writer.head(heads.v222),
  heads.v223,heads.v222,x.z.w.trust,x.z.p),
  /retroactive recovery checkpoint issuance by retired generation forbidden/);
});
