"use strict";
// v220: authenticated HTTPS read-back with nonce-bound Ed25519 retrieval proof.
// Protocol is read-only on the wire. Actual remote storage custody is unproven.
const https=require("node:https");
const {createHash,verify,timingSafeEqual}=require("node:crypto");
const {clientIdentity}=require("./v211-mutual-tls-witness");
const {peerPin}=require("./v210-https-witness-transport");
const {keys}=require("./v216-witness-succession");
const {verifyReceipt,IndependentEpochPublications}=require("./v219-independent-epoch-publications");
const DOMAIN="PALACO-INDUSTRIE/v220/remote-epoch-retrieval/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(x){throw new Error("DENY: "+x);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function hex(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function sha(x){return createHash("sha256").update(x).digest("hex");}
function canonical(x){return Buffer.from(JSON.stringify(x),"utf8");}
function endpoint(config,publicationId,challenge){
 const identity=clientIdentity(config);
 const u=new URL(identity.url);
 const pid=id(publicationId),nonce=hex(challenge);
 u.pathname="/v1/epoch/receipts/"+encodeURIComponent(pid);
 u.searchParams.set("challenge",nonce);
 return {identity,url:u};
}
function proofBytes(p){
 if(!obj(p)||p.domain!==DOMAIN||p.authorization!=="DENY")
  deny("incorrect retrieval proof domain");
 return canonical([DOMAIN,"READ_BACK",id(p.witnessId),id(p.publicationId),
  hex(p.challenge),hex(p.packetHash),"DENY"]);
}
function verifyResponse(reply,trust,witnessId,publicationId,challenge){
 if(!obj(reply)||!obj(reply.packet)||!obj(reply.proof))deny("malformed remote retrieval envelope");
 const receipt=verifyReceipt(reply.packet,trust),proof=reply.proof;
 if(proof.witnessId!==id(witnessId)||proof.publicationId!==id(publicationId)||
    proof.challenge!==hex(challenge)||receipt.witnessId!==witnessId||
    receipt.publicationId!==publicationId||
    proof.packetHash!==sha(canonical(reply.packet)))
  deny("retrieval proof/receipt binding mismatch");
 const trusted=keys(trust).get(witnessId);
 if(!trusted)deny("untrusted remote retrieval signer");
 if(typeof reply.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(reply.signature))
  deny("invalid retrieval signature encoding");
 const sig=Buffer.from(reply.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==reply.signature||
    !verify(null,proofBytes(proof),trusted.key,sig))
  deny("retrieval proof signature mismatch");
 return Object.freeze({receipt,packetHash:proof.packetHash,authorization:"DENY"});
}
function fetchReceipt(config,publicationId,challenge,timeoutMs=5000){
 const {identity,url}=endpoint(config,publicationId,challenge);
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>10000)
  return Promise.reject(new Error("DENY: invalid retrieval timeout"));
 return new Promise((resolve,reject)=>{
  let completed=false;
  const fail=e=>{if(!completed){completed=true;reject(e);}};
  const req=https.request(url,{method:"GET",ca:identity.ca,cert:identity.certificate,
   key:identity.key,rejectUnauthorized:true,agent:false,timeout:timeoutMs,
   maxHeaderSize:4096,headers:{accept:"application/json"}},res=>{
    if(!res.socket.authorized){res.resume();return fail(new Error("DENY: untrusted TLS retrieval peer"));}
    let actual;
    try{actual=peerPin(res.socket.getPeerCertificate(true).raw);}catch(e){res.resume();return fail(e);}
    if(!timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(identity.spkiPin,"hex"))){
      res.resume();return fail(new Error("DENY: retrieval server SPKI mismatch"));
    }
    if(res.statusCode!==200||res.headers.location||
       res.headers["content-type"]!=="application/json"){
      res.resume();return fail(new Error("DENY: unexpected remote retrieval response"));
    }
    let size=0;const chunks=[];
    res.on("data",chunk=>{
      size+=chunk.length;
      if(size>32768){req.destroy(new Error("DENY: oversized remote retrieval"));return;}
      chunks.push(chunk);
    });
    res.on("error",fail);
    res.on("end",()=>{if(!completed){completed=true;resolve(Buffer.concat(chunks).toString("utf8"));}});
   });
  req.on("timeout",()=>req.destroy(new Error("DENY: remote retrieval timeout")));
  req.on("error",fail);
  req.end();
 });
}
class RemoteEpochRetriever{
 constructor(registry){
  if(!(registry instanceof IndependentEpochPublications))deny("v219 receipt registry required");
  this.registry=registry;this.db=registry.db;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v220_retrievals(
   challenge TEXT PRIMARY KEY,publication_id TEXT NOT NULL,
   witness_id TEXT NOT NULL,spki_pin TEXT NOT NULL,
   outcome TEXT NOT NULL CHECK(outcome IN ('UNCERTAIN','VERIFIED','QUARANTINED')),
   packet_json TEXT,proof_json TEXT,proof_signature TEXT,
   result_event_hash TEXT
  );`);
 }
 async retrieve(config,publicationId,challenge,trust,pins,send=fetchReceipt){
  const {identity}=endpoint(config,publicationId,challenge);
  if(this.registry.state(pins).status==="QUARANTINED")
   deny("independent publication conflict quarantine persists");
  if(this.db.prepare("SELECT 1 FROM v220_retrievals WHERE publication_id=? AND witness_id=?")
    .get(publicationId,identity.witnessId))
   deny("repeated remote receipt lookup prohibited");
  if(this.db.prepare("SELECT 1 FROM v220_retrievals WHERE spki_pin=? AND witness_id<>?")
    .get(identity.spkiPin,identity.witnessId))
   deny("independent remote witnesses must use distinct pinned TLS keys");
  // Burn retrieval challenge before performing network I/O; no retry on timeout.
  this.db.prepare("INSERT INTO v220_retrievals VALUES(?,?,?,?,'UNCERTAIN',NULL,NULL,NULL,NULL)")
   .run(challenge,publicationId,identity.witnessId,identity.spkiPin);
  const raw=await send(config,publicationId,challenge);
  if(typeof raw!=="string"||Buffer.byteLength(raw)>32768)deny("malformed remote response size");
  let reply;
  try{reply=JSON.parse(raw);}catch{deny("malformed remote retrieval JSON");}
  verifyResponse(reply,trust,identity.witnessId,publicationId,challenge);
  // v219 receives the verified signed packet. Mismatched epoch/hash atomically
  // creates permanent split-view quarantine rather than an accepted receipt.
  const result=this.registry.receive(reply.packet,trust,pins);
  const verdict=result.verdict==="SIGNED_EPOCH_SPLIT_VIEW_QUARANTINED"?
    "QUARANTINED":"VERIFIED";
  this.db.prepare(`UPDATE v220_retrievals
    SET outcome=?,packet_json=?,proof_json=?,proof_signature=?,result_event_hash=?
    WHERE challenge=? AND outcome='UNCERTAIN'`)
   .run(verdict,JSON.stringify(reply.packet),JSON.stringify(reply.proof),
     reply.signature,result.eventHash,challenge);
  return Object.freeze({verdict:result.verdict,source:identity.witnessId,
   outcome:verdict,authorization:"DENY"});
 }
 audit(challenge,trust,pins){
  const row=this.db.prepare("SELECT * FROM v220_retrievals WHERE challenge=?").get(hex(challenge));
  if(!row)deny("unrecognized remote retrieval challenge");
  if(row.outcome==="UNCERTAIN")return Object.freeze({
   verdict:"REMOTE_RETRIEVAL_INDETERMINATE",authorization:"DENY"});
  const reply={packet:JSON.parse(row.packet_json),proof:JSON.parse(row.proof_json),
    signature:row.proof_signature};
  verifyResponse(reply,trust,row.witness_id,row.publication_id,challenge);
  const event=this.db.prepare("SELECT * FROM v219_events WHERE event_hash=?").get(row.result_event_hash);
  if(!event||JSON.stringify(reply.packet)!==event.packet_json||
     event.kind!==(row.outcome==="QUARANTINED"?"CONFLICT":"RECEIPT"))
   deny("retrieval evidence not attached to durable publication event");
  if(row.outcome==="QUARANTINED"&&this.registry.state(pins).status!=="QUARANTINED")
   deny("retrieval quarantine was removed");
  return Object.freeze({verdict:"SIGNED_REMOTE_RETRIEVAL_ARCHIVE_AUDITED_ONLY",
   source:row.witness_id,outcome:row.outcome,authorization:"DENY"});
 }
}
module.exports={DOMAIN,endpoint,proofBytes,verifyResponse,fetchReceipt,RemoteEpochRetriever};
