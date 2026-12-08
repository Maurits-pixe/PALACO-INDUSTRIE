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
test("v225 independently signed first recovery checkpoint receipt is archived but not quorum",async t=>{
 const x=await setup225(t),cp=x.candidate();
 x.issue(x.v.second);
 const result=x.receive(signed225(cp,x.witness));
 assert.equal(result.authorization,"DENY");
 assert.throws(()=>x.audit(),/two independent recovery publication witnesses required/);
});
test("v225 two independently signed source receipts establish exact recovery checkpoint continuity",async t=>{
 const x=await setup225(t),cp=x.candidate();
 x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0));
 x.receive(signed225(cp,x.witness,1));
 const outcome=x.audit();
 assert.equal(outcome.witnesses,2);assert.equal(outcome.events,2);
});
test("v225 different independent receipt witness key cannot overlap v223 rotated signers",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 assert.throws(()=>x.receive(signed225(cp,x.v.second),x.v.second.trust),
  /publication key overlaps recovery or historical checkpoint signer/);
});
test("v225 duplicate independent publication ID is rejected",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 const packet=signed225(cp,x.witness);
 x.receive(packet);
 assert.throws(()=>x.receive(packet),/duplicate publication ID/);
});
test("v225 one witness cannot submit multiple receipts for same recovery revision",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness));
 assert.throws(()=>x.receive(signed225(cp,x.witness)),
  /one witness cannot submit another receipt for same checkpoint/);
});
test("v225 forged Ed25519 receipt signature is rejected before recording",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 const packet=signed225(cp,x.witness);packet.signature="!";
 assert.throws(()=>x.receive(packet),/malformed publication signature/);
 assert.equal(x.publication.head(x.anchors().v222).sequence,0);
});
test("v225 stale independently supplied predecessor pin refuses receipt",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 assert.throws(()=>x.receive(signed225(cp,x.witness),x.witness.trust,
  {sequence:0,hash:"0".repeat(64)}),
 /independently pinned publication predecessor mismatch/);
});
test("v225 signed contradictory checkpoint hash creates durable conflict quarantine",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 const packet=signed225(cp,x.witness,0,{checkpointHash:"f".repeat(64)});
 const result=x.receive(packet);
 assert.equal(result.verdict,"SIGNED_RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED");
 assert.equal(x.audit().verdict,"RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED");
});
test("v225 signed contradictory generation triggers quarantine",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 assert.equal(x.receive(signed225(cp,x.witness,0,{generation:cp.generation+1})).verdict,
  "SIGNED_RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED");
});
test("v225 permanent local quarantine blocks all future receipt intake",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0,{checkpointHash:"f".repeat(64)}));
 assert.throws(()=>x.receive(signed225(cp,x.witness,1)),
  /signed recovery publication quarantine persists/);
});
test("v225 signed historical receipts of two recovery generations remain valid",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0));x.receive(signed225(cp,x.witness,1));
 x.v.append(x.v.prepare(x.v.third,x.v.second));
 const newer=x.candidate();x.issue(x.v.third);
 x.receive(signed225(newer,x.witness,0));x.receive(signed225(newer,x.witness,1));
 assert.equal(x.audit().events,4);
});
test("v225 removal of a receipt event fails independently pinned historical head",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0));x.receive(signed225(cp,x.witness,1));
 const pinned=x.publication.head(x.anchors().v222);
 x.publication.db.exec("DELETE FROM v225_events WHERE sequence=2");
 assert.throws(()=>x.audit(pinned),
  /orphaned independent publication receipt|externally pinned publication receipt rollback/);
});
test("v225 altered archived Ed25519 receipt signature fails full historical audit",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0));x.receive(signed225(cp,x.witness,1));
 const pinned=x.publication.head(x.anchors().v222);
 const row=x.publication.db.prepare("SELECT packet_json FROM v225_events WHERE sequence=1").get();
 const tampered=JSON.parse(row.packet_json);tampered.signature="!";
 x.publication.db.prepare("UPDATE v225_events SET packet_json=? WHERE sequence=1").run(
  JSON.stringify(tampered));
 assert.throws(()=>x.audit(pinned),/malformed publication signature/);
});
test("v225 missing conflict quarantine fails signed split-view historical replay",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0,{checkpointHash:"f".repeat(64)}));
 const pinned=x.publication.head(x.anchors().v222);
 x.publication.db.exec("DELETE FROM v225_quarantine");
 assert.throws(()=>x.audit(pinned),/signed recovery publication quarantine removed or altered/);
});
test("v225 keeps original conflict quarantine and outbound non-replay in DENY",async t=>{
 const x=await setup225(t),cp=x.candidate();x.issue(x.v.second);
 x.receive(signed225(cp,x.witness,0));x.receive(signed225(cp,x.witness,1));
 assert.equal(x.audit().authorization,"DENY");
 assert.equal(x.z.x.registry.state().status,"QUARANTINED");
 assert.equal(x.z.x.journal.db.prepare("SELECT state FROM v212_attempts").get().state,"UNCERTAIN");
});
