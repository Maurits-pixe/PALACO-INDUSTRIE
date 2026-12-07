"use strict";
// v213 — authenticated read-only witness status inquiries.
// Never posts a publication and never converts a signed status claim into durability proof.
const https=require("node:https");
const {createHash,createPublicKey,verify,timingSafeEqual}=require("node:crypto");
const {clientIdentity}=require("./v211-mutual-tls-witness");
const {peerPin}=require("./v210-https-witness-transport");
const {WitnessDeliveryJournal}=require("./v212-witness-delivery-journal");
const DOMAIN="PALACO-INDUSTRIE/v213/status-inquiry/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function hex(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function requestBytes(row,challenge){
 if(!obj(row))deny("invalid durable attempt");
 return Buffer.from(JSON.stringify([DOMAIN,"READ_ONLY_INQUIRY",id(row.witness_id),
  id(row.publication_id),id(challenge),hex(row.request_hash)]),"utf8");
}
function statusBytes(s){
 if(!obj(s)||s.domain!==DOMAIN||s.authorization!=="DENY"||
    !["FOUND_CLAIM","NOT_FOUND_CLAIM","UNKNOWN_CLAIM"].includes(s.status))
  deny("invalid signed status claim");
 return Buffer.from(JSON.stringify([DOMAIN,"SIGNED_STATUS",id(s.witnessId),
  id(s.publicationId),id(s.challenge),hex(s.requestHash),s.status,
  s.status==="FOUND_CLAIM"?hex(s.receiptDigest):
   s.receiptDigest===null?null:deny("unexpected missing-state receipt"),
  "DENY"]),"utf8");
}
function verifyStatus(envelope,row,challenge,trust){
 if(!obj(envelope)||!obj(envelope.status)||!obj(trust)||
    !Array.isArray(trust.witnesses))deny("invalid inquiry evidence");
 const s=envelope.status;
 if(s.witnessId!==row.witness_id||s.publicationId!==row.publication_id||
    s.challenge!==challenge||s.requestHash!==row.request_hash)
  deny("status response binding mismatch");
 const bytes=statusBytes(s);
 const w=trust.witnesses.find(x=>x.id===s.witnessId);
 if(!w||typeof w.publicKeyPem!=="string")deny("unknown status witness");
 let key;
 try{key=createPublicKey(w.publicKeyPem);}catch{deny("malformed status witness key");}
 if(key.asymmetricKeyType!=="ed25519")deny("status signer algorithm mismatch");
 const signature=envelope.signature;
 if(typeof signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(signature))
  deny("invalid status signature encoding");
 const raw=Buffer.from(signature,"base64");
 if(raw.length!==64||raw.toString("base64")!==signature||
    !verify(null,bytes,key,raw))deny("status signature invalid");
 return Object.freeze({status:s.status,receiptDigest:s.receiptDigest,authorization:"DENY"});
}
function inquiryTransport(config,body,timeoutMs=5000){
 const e=clientIdentity(config);
 if(!Buffer.isBuffer(body)||body.length===0||body.length>4096)
  return Promise.reject(new Error("DENY: oversized inquiry"));
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>10000)
  return Promise.reject(new Error("DENY: invalid inquiry timeout"));
 const url=new URL(e.url);
 url.pathname="/v1/witness/status";
 return new Promise((resolve,reject)=>{
  let completed=false;
  const fail=err=>{if(!completed){completed=true;reject(err);}};
  const req=https.request(url,{method:"POST",ca:e.ca,cert:e.certificate,key:e.key,
   rejectUnauthorized:true,agent:false,timeout:timeoutMs,maxHeaderSize:4096,
   headers:{"content-type":"application/json","accept":"application/json",
    "content-length":body.length}},res=>{
    if(!res.socket.authorized){res.resume();return fail(new Error("DENY: unauthenticated TLS status peer"));}
    let actual;
    try{actual=peerPin(res.socket.getPeerCertificate(true).raw);}catch(error){res.resume();return fail(error);}
    if(!timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(e.spkiPin,"hex"))){
     res.resume();return fail(new Error("DENY: status TLS SPKI pin mismatch"));
    }
    if(res.statusCode!==200||res.headers.location){
     res.resume();return fail(new Error("DENY: unexpected status HTTP response"));
    }
    if(res.headers["content-type"]!=="application/json"){
     res.resume();return fail(new Error("DENY: invalid status MIME"));
    }
    const chunks=[];let total=0;
    res.on("data",chunk=>{
     total+=chunk.length;
     if(total>16384){req.destroy(new Error("DENY: oversized status reply"));return;}
     chunks.push(chunk);
    });
    res.on("error",fail);
    res.on("end",()=>{if(completed)return;completed=true;resolve(Buffer.concat(chunks).toString("utf8"));});
   });
  req.on("timeout",()=>req.destroy(new Error("DENY: status query timeout")));
  req.on("error",fail);
  req.end(body);
 });
}
class RemoteStatusInquiry{
 constructor(journal){
  if(!(journal instanceof WitnessDeliveryJournal))deny("invalid outbound journal");
  this.journal=journal;this.db=journal.db;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v213_inquiries(
    challenge TEXT PRIMARY KEY,publication_id TEXT NOT NULL,
    request_hash TEXT NOT NULL,status TEXT NOT NULL,
    response_json TEXT,signature TEXT
  );`);
 }
 async inquire(config,publicationId,challenge,trust,send=inquiryTransport){
  id(publicationId);id(challenge);
  const peer=clientIdentity(config),row=this.db.prepare(
   "SELECT * FROM v212_attempts WHERE publication_id=?").get(publicationId);
  if(!row||row.witness_id!==peer.witnessId)deny("unrecognized remote inquiry target");
  if(this.journal.registry.state().status==="QUARANTINED")deny("split-view quarantine persists");
  // Check journal and any already held receipt before asking a remote service.
  this.journal.evidence(publicationId,trust);
  const body=requestBytes(row,challenge);
  this.db.prepare("INSERT INTO v213_inquiries VALUES(?,?,?,'UNCERTAIN',NULL,NULL)")
   .run(challenge,publicationId,row.request_hash);
  let raw;
  try{raw=await send(config,body);}catch(e){throw e;}
  if(typeof raw!=="string"||Buffer.byteLength(raw)>16384)
   deny("invalid remote status reply size");
  let envelope;
  try{envelope=JSON.parse(raw);}catch{deny("malformed status reply");}
  const verified=verifyStatus(envelope,row,challenge,trust);
  const receipt=this.db.prepare("SELECT receipt_digest FROM v209_publications WHERE publication_id=?")
   .get(publicationId);
  const stored=this.db.prepare("SELECT receipt_digest FROM v211_remote_acks WHERE publication_id=?")
   .get(publicationId);
  if(verified.status==="FOUND_CLAIM"&&
     ((receipt&&receipt.receipt_digest!==verified.receiptDigest)||
      (stored&&stored.receipt_digest!==verified.receiptDigest)))
   deny("remote/local receipt conflict requires quarantine");
  // Commit only signed evidence: never change v212 status or publish the request.
  this.db.prepare("UPDATE v213_inquiries SET status=?,response_json=?,signature=? WHERE challenge=? AND status='UNCERTAIN'")
   .run(verified.status,JSON.stringify(envelope.status),envelope.signature,challenge);
  return Object.freeze({verdict:"SIGNED_REMOTE_STATUS_EVIDENCE_ONLY",
   status:verified.status,localReceipt:!!receipt,authorization:"DENY"});
 }
 audit(challenge,trust){
  const row=this.db.prepare("SELECT * FROM v213_inquiries WHERE challenge=?").get(id(challenge));
  if(!row)deny("missing status inquiry");
  const attempt=this.db.prepare("SELECT * FROM v212_attempts WHERE publication_id=?")
   .get(row.publication_id);
  if(!attempt||attempt.request_hash!==row.request_hash)
   deny("outbound/status chain changed");
  if(row.status==="UNCERTAIN")return Object.freeze({verdict:"STATUS_INQUIRY_INDETERMINATE",authorization:"DENY"});
  const result=verifyStatus({status:JSON.parse(row.response_json),signature:row.signature},
   attempt,challenge,trust);
  if(result.status!==row.status)deny("stored status altered");
  return Object.freeze({verdict:"SIGNED_STATUS_ARCHIVE_VERIFIED_ONLY",
   status:result.status,authorization:"DENY"});
 }
}
module.exports={DOMAIN,requestBytes,statusBytes,verifyStatus,inquiryTransport,RemoteStatusInquiry};
