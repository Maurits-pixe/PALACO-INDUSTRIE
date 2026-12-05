"use strict";
// v211: mutual TLS transport and separately signed remote storage claim.
// The remote acknowledgement is a signed claim, not independently proven disk durability.
const https=require("node:https");
const {createHash,createPrivateKey,createPublicKey,verify,X509Certificate,timingSafeEqual}=
 require("node:crypto");
const {endpoint,requestBytes,peerPin}=require("./v210-https-witness-transport");
const {verifyReceipt}=require("./v209-witness-publication");
const DOMAIN="PALACO-INDUSTRIE/v211/remote-storage-ack/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function hex(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function clientIdentity(config){
 const base=endpoint(config);
 if(typeof config.clientCertificatePem!=="string"||typeof config.clientPrivateKeyPem!=="string"||
   config.clientCertificatePem.length>20000||config.clientPrivateKeyPem.length>10000)
   deny("missing client mTLS identity");
 let cert,key;
 try{
  cert=new X509Certificate(config.clientCertificatePem);
  key=createPrivateKey(config.clientPrivateKeyPem);
 }catch{deny("malformed client mTLS identity");}
 if(!cert.checkPrivateKey(key))deny("client TLS certificate/key mismatch");
 return {...base,certificate:config.clientCertificatePem,key:config.clientPrivateKeyPem};
}
function acknowledgementBytes(ack){
 if(!obj(ack)||ack.domain!==DOMAIN||ack.status!=="REMOTE_DURABLE_CLAIM"||
   ack.authorization!=="DENY")deny("invalid signed remote acknowledgement");
 return Buffer.from(JSON.stringify([DOMAIN,"STORAGE_ACK",
  id(ack.witnessId),id(ack.publicationId),hex(ack.receiptDigest),
  id(ack.storageId),"REMOTE_DURABLE_CLAIM","DENY"]),"utf8");
}
function verifyAcknowledgement(packet,receipt,trust){
 if(!obj(packet)||!obj(packet.ack)||!obj(packet.publication)||
    !obj(receipt)||!obj(trust)||!Array.isArray(trust.witnesses))deny("invalid acknowledgement envelope");
 const ack=packet.ack,bytes=acknowledgementBytes(ack);
 if(ack.witnessId!==receipt.witnessId||ack.publicationId!==receipt.publicationId||
    ack.receiptDigest!==receipt.receiptDigest)deny("acknowledgement not bound to publication");
 const entry=trust.witnesses.find(w=>w.id===ack.witnessId);
 if(!entry||typeof entry.publicKeyPem!=="string")deny("unknown acknowledgement signer");
 let key;
 try{key=createPublicKey(entry.publicKeyPem);}catch{deny("invalid witness verification key");}
 if(key.asymmetricKeyType!=="ed25519")deny("wrong acknowledgement key algorithm");
 if(typeof packet.ackSignature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(packet.ackSignature))
  deny("invalid acknowledgement signature encoding");
 const sig=Buffer.from(packet.ackSignature,"base64");
 if(sig.length!==64||sig.toString("base64")!==packet.ackSignature||
   !verify(null,bytes,key,sig))deny("invalid acknowledgement signature");
 return Object.freeze({verdict:"SIGNED_REMOTE_DURABILITY_CLAIM_ONLY",
  storageId:ack.storageId,receiptDigest:ack.receiptDigest,authorization:"DENY"});
}
function mutualTransport(config,body,timeoutMs=5000){
 const e=clientIdentity(config);
 if(!Buffer.isBuffer(body)||body.length===0||body.length>65536)
  return Promise.reject(new Error("DENY: invalid publication request payload"));
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>10000)
  return Promise.reject(new Error("DENY: invalid transport timeout"));
 return new Promise((resolve,reject)=>{
  let completed=false;
  const fail=err=>{if(!completed){completed=true;reject(err);}};
  const req=https.request(e.url,{method:"POST",ca:e.ca,cert:e.certificate,key:e.key,
   rejectUnauthorized:true,agent:false,timeout:timeoutMs,maxHeaderSize:4096,
   headers:{"content-type":"application/json","accept":"application/json",
    "content-length":body.length}},res=>{
    if(!res.socket.authorized){res.resume();return fail(new Error("DENY: unauthenticated TLS server"));}
    let actual;
    try{actual=peerPin(res.socket.getPeerCertificate(true).raw);}catch(error){res.resume();return fail(error);}
    if(!timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(e.spkiPin,"hex"))){
     res.resume();return fail(new Error("DENY: TLS SPKI pin mismatch"));
    }
    if(res.statusCode!==200||res.headers.location){
     res.resume();return fail(new Error("DENY: unexpected witness response status"));
    }
    if(res.headers["content-type"]!=="application/json"){
     res.resume();return fail(new Error("DENY: unexpected witness MIME type"));
    }
    const chunks=[];let total=0;
    res.on("data",chunk=>{
     total+=chunk.length;
     if(total>65536){req.destroy(new Error("DENY: oversized witness response"));return;}
     chunks.push(chunk);
    });
    res.on("error",fail);
    res.on("end",()=>{if(completed)return;completed=true;resolve(Buffer.concat(chunks).toString("utf8"));});
   });
  req.on("timeout",()=>req.destroy(new Error("DENY: witness transport timeout")));
  req.on("error",fail);
  req.end(body);
 });
}
async function publishMutual(config,head,publicationId,trust,registry,send=mutualTransport){
 const e=clientIdentity(config);
 if(!registry||!registry.db||typeof registry.receive!=="function"||
   typeof registry.state!=="function")deny("missing durable witness registry");
 if(registry.state().status==="QUARANTINED")deny("split-view quarantine persists");
 const request=requestBytes(head,publicationId);
 const response=await send(config,request);
 if(typeof response!=="string"||Buffer.byteLength(response)>65536)
  deny("invalid witness response size");
 let packet;
 try{packet=JSON.parse(response);}catch{deny("invalid witness JSON");}
 const receipt=verifyReceipt(packet.publication,trust);
 if(receipt.witnessId!==e.witnessId||receipt.registerId!==head.registerId||
   receipt.sequence!==head.sequence||receipt.digest!==head.digest||
   receipt.publicationId!==publicationId)deny("remote receipt does not match request");
 const ack=verifyAcknowledgement(packet,receipt,trust);
 // No remote claim is stored or accepted before BOTH signatures validate.
 registry.db.exec(`CREATE TABLE IF NOT EXISTS v211_remote_acks(
   publication_id TEXT PRIMARY KEY,witness_id TEXT NOT NULL,
   receipt_digest TEXT NOT NULL,storage_id TEXT NOT NULL,
   ack_json TEXT NOT NULL,signature TEXT NOT NULL
  );`);
 if(registry.db.prepare("SELECT 1 FROM v211_remote_acks WHERE publication_id=?").get(publicationId))
  deny("remote storage acknowledgement replay");
 const result=registry.receive(packet.publication,trust);
 if(result.verdict!=="WITNESS_RECEIPT_RECORDED_ONLY")
  deny("publication quarantined; no accepted acknowledgement");
 // Failure between these two separate DB transactions remains uncertain.
 registry.db.prepare("INSERT INTO v211_remote_acks VALUES(?,?,?,?,?,?)")
  .run(publicationId,receipt.witnessId,receipt.receiptDigest,ack.storageId,
   JSON.stringify(packet.ack),packet.ackSignature);
 return Object.freeze({verdict:"SIGNED_REMOTE_DURABILITY_CLAIM_RECORDED_ONLY",
  receiptDigest:receipt.receiptDigest,storageId:ack.storageId,authorization:"DENY"});
}
function auditAcknowledgement(registry,publicationId,trust){
 if(!registry||!registry.db)deny("invalid acknowledgement registry");
 const row=registry.db.prepare("SELECT * FROM v211_remote_acks WHERE publication_id=?")
  .get(id(publicationId));
 if(!row)deny("missing stored acknowledgement");
 const published=registry.db.prepare("SELECT * FROM v209_publications WHERE publication_id=?")
  .get(publicationId);
 if(!published)deny("missing attached witness receipt");
 const packet={publication:{receipt:JSON.parse(published.receipt_json),signature:published.signature},
  ack:JSON.parse(row.ack_json),ackSignature:row.signature};
 const receipt=verifyReceipt(packet.publication,trust);
 if(receipt.receiptDigest!==row.receipt_digest||receipt.witnessId!==row.witness_id||
   published.receipt_digest!==receipt.receiptDigest||
   published.witness_id!==receipt.witnessId||
   published.digest!==receipt.digest||published.sequence!==receipt.sequence)
  deny("tampered locally retained publication");
 const verified=verifyAcknowledgement(packet,receipt,trust);
 if(verified.storageId!==row.storage_id)deny("tampered stored acknowledgement ID");
 return Object.freeze({verdict:"SIGNED_REMOTE_ACK_ARCHIVE_AUDITED_ONLY",
  storageId:row.storage_id,authorization:"DENY"});
}
module.exports={DOMAIN,clientIdentity,acknowledgementBytes,verifyAcknowledgement,
 mutualTransport,publishMutual,auditAcknowledgement};
