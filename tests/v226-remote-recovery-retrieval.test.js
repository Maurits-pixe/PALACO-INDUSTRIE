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

const {RecoveryCheckpointPublications,receiptBytes:receiptBytes225}=
 require("../security/v225-recovery-checkpoint-publications");
let publicationSerial225=0;
function externalWitnessGroup(){return group("P");}
function signed225(checkpoint,signer,index=0,overrides={}){
 const row={domain:"PALACO-INDUSTRIE/v225/independent-recovery-checkpoint-publication/1",
  registerId:checkpoint.registerId,witnessId:signer.trust.witnesses[index].id,
  publicationId:"v225-publication-"+(++publicationSerial225),
  checkpointRevision:checkpoint.revision,generation:checkpoint.generation,
  checkpointHash:createHash("sha256").update(epochRecoveryBytes(checkpoint)).digest("hex"),
  authorization:"DENY",...overrides};
 return {receipt:row,signature:sign(null,receiptBytes225(row),
  signer.privateKeys[index].privateKey).toString("base64")};
}
async function setup225(t){
 const x=await setup224(t);
 const witness=externalWitnessGroup();
 const publication=new RecoveryCheckpointPublications(x.writer);
 function anchors(){
  const h=x.heads();
  return {v224:x.writer.head(h.v222),v223:h.v223,v222:h.v222};
 }
 function candidate(){
  const h=x.heads(),previous=x.writer.head(h.v222);
  return x.writer.candidate(previous,h.v223,h.v222,x.z.w.trust,x.z.p);
 }
 function receive(packet,trust=witness.trust,source=publication.head(anchors().v222)){
  const a=anchors();
  return publication.receive(packet,trust,source,a.v224,a.v223,a.v222,x.z.w.trust,x.z.p);
 }
 function audit(head=publication.head(anchors().v222),trust=witness.trust){
  const a=anchors();
  return publication.audit(head,trust,a.v224,a.v223,a.v222,x.z.w.trust,x.z.p);
 }
 return {...x,witness,publication,anchors,candidate,receive,audit};
}

const {RemoteRecoveryRetriever,proofBytes:proofBytes226,endpoint:endpoint226,
 fetchReceipt:fetchReceipt226}=
 require("../security/v226-remote-recovery-retrieval");
function proof226(w,packet,nonce,overrides={}){
 const proof={domain:"PALACO-INDUSTRIE/v226/remote-recovery-receipt-retrieval/1",
  witnessId:packet.receipt.witnessId,publicationId:packet.receipt.publicationId,
  challenge:nonce,packetHash:createHash("sha256").update(
    Buffer.from(JSON.stringify(packet))).digest("hex"),
  authorization:"DENY",...overrides};
 const index=w.trust.witnesses.findIndex(x=>x.id===proof.witnessId);
 return {packet,proof,signature:sign(null,proofBytes226(proof),
  w.privateKeys[index>=0?index:0].privateKey).toString("base64")};
}
async function setup226(t){
 const x=await setup225(t),cp=x.candidate();
 x.issue(x.v.second);
 const retriever=new RemoteRecoveryRetriever(x.publication);
 const config={url:"https://localhost:443/v1/witness/publish",
  caPem:tlsCert.cert,clientCertificatePem:clientCert.cert,
  clientPrivateKeyPem:clientCert.key,spkiSha256:pin,witnessId:"P0"};
 function anchors(){
  const h=x.anchors();
  return {...h,v225:x.publication.head(h.v222),
   receiptTrust:x.z.w.trust,pins:x.z.p};
 }
 return {...x,cp,retriever,config,retrievalAnchors:anchors};
}
test("v226 validates signed readback and archives exact v225 receipt event",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness,0);
 const result=await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_config,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 assert.equal(result.outcome,"VERIFIED");assert.equal(result.authorization,"DENY");
 assert.equal(x.retriever.audit(result.challenge,x.witness.trust,x.retrievalAnchors()).outcome,
  "VERIFIED");
});
test("v226 second independent source with distinct TLS SPKI proves v225 quorum",async t=>{
 const x=await setup226(t);
 const first=signed225(x.cp,x.witness,0),second=signed225(x.cp,x.witness,1);
 await x.retriever.retrieve(x.config,first.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,first,nonce)));
 const config2={...x.config,witnessId:"P1",spkiSha256:"b".repeat(64)};
 const secondResult=await x.retriever.retrieve(config2,second.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,second,nonce)));
 assert.equal(secondResult.outcome,"VERIFIED");
 assert.equal(x.audit().witnesses,2);
});
test("v226 nominally independent sources sharing TLS pin are rejected",async t=>{
 const x=await setup226(t);
 const a=signed225(x.cp,x.witness,0),b=signed225(x.cp,x.witness,1);
 await x.retriever.retrieve(x.config,a.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,a,nonce)));
 await assert.rejects(x.retriever.retrieve({...x.config,witnessId:"P1"},
  b.receipt.publicationId,x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,b,nonce))),
  /cannot share a pinned TLS key/);
});
test("v226 rejects forged signed readback proof and retains UNCERTAIN state",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>{
    const p=proof226(x.witness,packet,nonce);p.signature="!";
    return JSON.stringify(p);
  }),/malformed remote recovery retrieval signature/);
 assert.equal(x.retriever.db.prepare("SELECT outcome FROM v226_retrievals").get().outcome,
  "UNCERTAIN");
});
test("v226 mismatched challenge rejects replay of previous signed readback",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,"0".repeat(64)))),
 /signed recovery readback packet\/challenge binding mismatch/);
});
test("v226 unexpected source cannot present another witness's signed packet",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness,1);
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce))),
 /signed recovery readback packet\/challenge binding mismatch/);
});
test("v226 malformed remote payload fails closed without v225 publication",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),async()=>"not-json"),
 /malformed remote recovery JSON/);
 assert.equal(x.publication.head(x.anchors().v222).sequence,0);
});
test("v226 interrupted readback burns receipt challenge and forbids automatic retry",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 let calls=0;
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),async()=>{calls++;throw Error("disconnected");}),
 /disconnected/);
 await assert.rejects(x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),async()=>{calls++;return "{}";}),
 /UNIQUE constraint failed/);
 assert.equal(calls,1);
});
test("v226 signed conflicting remote checkpoint triggers durable v225 quarantine",async t=>{
 const x=await setup226(t);
 const packet=signed225(x.cp,x.witness,0,{checkpointHash:"f".repeat(64)});
 const result=await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 assert.equal(result.outcome,"QUARANTINED");
 assert.equal(x.retriever.audit(result.challenge,x.witness.trust,x.retrievalAnchors()).outcome,
  "QUARANTINED");
});
test("v226 signed conflict blocks a second remote retrieval before network call",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness,0,
  {checkpointHash:"f".repeat(64)});
 await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 let called=false;
 const next=signed225(x.cp,x.witness,1);
 await assert.rejects(x.retriever.retrieve({...x.config,witnessId:"P1",
  spkiSha256:"b".repeat(64)},next.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),async()=>{
   called=true;return "{}";
  }),/signed recovery publication quarantine persists/);
 assert.equal(called,false);
});
test("v226 altering archived signed proof invalidates historical retrieval audit",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 const r=await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 x.retriever.db.prepare("UPDATE v226_retrievals SET proof_signature='!' WHERE challenge=?")
  .run(r.challenge);
 assert.throws(()=>x.retriever.audit(r.challenge,x.witness.trust,x.retrievalAnchors()),
 /malformed remote recovery retrieval signature/);
});
test("v226 removed v225 event breaks recovered receipt continuity",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 const r=await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 x.retriever.db.exec("DELETE FROM v225_events");
 assert.throws(()=>x.retriever.audit(r.challenge,x.witness.trust,x.retrievalAnchors()),
 /remote recovery evidence not bound to historical receipt event/);
});
test("v226 rejects HTTP endpoints before any request",async t=>{
 const x=await setup226(t);
 assert.throws(()=>endpoint226({...x.config,url:"http://localhost/v1/recovery"},
  "test-id","a".repeat(64)),/HTTPS|https|protocol/);
});
test("v226 local genuine mTLS GET enforces trust and proof-bound recovery response",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 const server=https.createServer({key:tlsCert.key,cert:tlsCert.cert,
  ca:clientCert.cert,requestCert:true,rejectUnauthorized:true},(req,res)=>{
   assert.equal(req.method,"GET");assert.equal(req.client.authorized,true);
   const request=new URL(req.url,"https://localhost");
   assert.equal(request.pathname,"/v1/recovery/receipts/"+packet.receipt.publicationId);
   res.writeHead(200,{"content-type":"application/json"});
   res.end(JSON.stringify(proof226(x.witness,packet,request.searchParams.get("challenge"))));
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const config={...x.config,url:"https://localhost:"+server.address().port+"/v1/witness/publish"};
 const r=await x.retriever.retrieve(config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors());
 assert.equal(r.outcome,"VERIFIED");
});
test("v226 correct CA but incorrect TLS SPKI pin rejects local HTTPS server",async t=>{
 const x=await setup226(t),server=https.createServer({
  key:tlsCert.key,cert:tlsCert.cert,ca:clientCert.cert,
  requestCert:true,rejectUnauthorized:true},(_req,res)=>{
    res.writeHead(200,{"content-type":"application/json"});res.end("{}");
  });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 await assert.rejects(fetchReceipt226({...x.config,
  url:"https://localhost:"+server.address().port+"/v1/witness/publish",
  spkiSha256:"0".repeat(64)},"receipt-1","a".repeat(64)),
 /recovery retrieval server SPKI mismatch/);
});
test("v226 guarantees original incident quarantine and outbound replay prohibition",async t=>{
 const x=await setup226(t),packet=signed225(x.cp,x.witness);
 const r=await x.retriever.retrieve(x.config,packet.receipt.publicationId,
  x.witness.trust,x.retrievalAnchors(),
  async(_cfg,_id,nonce)=>JSON.stringify(proof226(x.witness,packet,nonce)));
 assert.equal(r.authorization,"DENY");
 assert.equal(x.z.x.registry.state().status,"QUARANTINED");
 assert.equal(x.z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
