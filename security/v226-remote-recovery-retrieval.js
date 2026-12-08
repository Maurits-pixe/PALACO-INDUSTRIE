"use strict";
// v226 — read-only, pinned mTLS recovery-receipt retrieval; distinct domain
// from v220, no remote publication and no claim of external physical custody.
const https=require("node:https");
const {randomBytes,createHash,verify,timingSafeEqual}=require("node:crypto");
const {clientIdentity}=require("./v211-mutual-tls-witness");
const {peerPin}=require("./v210-https-witness-transport");
const {keys}=require("./v216-witness-succession");
const {RecoveryCheckpointPublications,verifyReceipt}=require("./v225-recovery-checkpoint-publications");
const DOMAIN="PALACO-INDUSTRIE/v226/remote-recovery-receipt-retrieval/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hex(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid SHA-256 digest");return v;}
function enc(v){return Buffer.from(JSON.stringify(v),"utf8");}
function sha(v){return createHash("sha256").update(v).digest("hex");}
function endpoint(config,publicationId,challenge){
 const identity=clientIdentity(config),url=new URL(identity.url);
 const pid=id(publicationId),nonce=hex(challenge);
 url.pathname="/v1/recovery/receipts/"+encodeURIComponent(pid);
 url.search="";url.searchParams.set("challenge",nonce);
 return {identity,url};
}
function proofBytes(p){
 if(!obj(p)||p.domain!==DOMAIN||p.authorization!=="DENY")
  deny("incorrect recovery retrieval proof domain");
 return enc([DOMAIN,"READBACK",id(p.witnessId),id(p.publicationId),
  hex(p.challenge),hex(p.packetHash),"DENY"]);
}
function verifyResponse(reply,trust,witnessId,publicationId,challenge){
 if(!obj(reply)||!obj(reply.packet)||!obj(reply.proof))
  deny("malformed remote recovery envelope");
 const receipt=verifyReceipt(reply.packet,trust),proof=reply.proof;
 if(proof.witnessId!==id(witnessId)||proof.publicationId!==id(publicationId)||
    proof.challenge!==hex(challenge)||receipt.witnessId!==witnessId||
    receipt.publicationId!==publicationId||
    proof.packetHash!==sha(enc(reply.packet)))
  deny("signed recovery readback packet/challenge binding mismatch");
 const trusted=keys(trust).get(witnessId);
 if(!trusted)deny("untrusted recovery retrieval witness");
 if(typeof reply.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(reply.signature))
  deny("malformed remote recovery retrieval signature");
 const signature=Buffer.from(reply.signature,"base64");
 if(signature.length!==64||signature.toString("base64")!==reply.signature||
    !verify(null,proofBytes(proof),trusted.key,signature))
  deny("incorrect recovery retrieval proof signature");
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
    try{actual=peerPin(res.socket.getPeerCertificate(true).raw);}
    catch(e){res.resume();return fail(e);}
    if(!timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(identity.spkiPin,"hex"))){
      res.resume();return fail(new Error("DENY: recovery retrieval server SPKI mismatch"));
    }
    if(res.statusCode!==200||res.headers.location||
       res.headers["content-type"]!=="application/json"){
      res.resume();return fail(new Error("DENY: unexpected remote recovery retrieval response"));
    }
    const chunks=[];let total=0;
    res.on("data",chunk=>{
      total+=chunk.length;
      if(total>32768){req.destroy(new Error("DENY: oversized recovery retrieval response"));return;}
      chunks.push(chunk);
    });
    res.on("error",fail);
    res.on("end",()=>{if(!completed){completed=true;resolve(Buffer.concat(chunks).toString("utf8"));}});
   });
  req.on("timeout",()=>req.destroy(new Error("DENY: recovery retrieval timeout")));
  req.on("error",fail);req.end();
 });
}
class RemoteRecoveryRetriever{
 constructor(registry){
  if(!(registry instanceof RecoveryCheckpointPublications))
   deny("authenticated v225 publication registry required");
  this.registry=registry;this.db=registry.db;this.registerId=registry.registerId;
  this.db.exec(`CREATE TABLE IF NOT EXISTS v226_retrievals(
   challenge TEXT PRIMARY KEY,publication_id TEXT NOT NULL,
   witness_id TEXT NOT NULL,spki_pin TEXT NOT NULL,
   outcome TEXT NOT NULL CHECK(outcome IN ('UNCERTAIN','VERIFIED','QUARANTINED')),
   packet_json TEXT,proof_json TEXT,proof_signature TEXT,
   result_event_hash TEXT,UNIQUE(publication_id,witness_id)
  );`);
 }
 _pins(a){
  if(!obj(a)||!obj(a.v225)||!obj(a.v224)||!obj(a.v223)||!obj(a.v222)||
    !obj(a.receiptTrust)||!obj(a.pins))deny("missing pinned recovery evidence");
 }
 _preflight(trust,anchors){
  this._pins(anchors);
  this.registry._sourceSeparation(trust,anchors.receiptTrust);
  this.registry._chain(anchors.v224,anchors.v223,anchors.v222,anchors.receiptTrust,anchors.pins);
  const local=this.registry.head(anchors.v222);
  if(local.sequence!==anchors.v225.sequence||local.hash!==anchors.v225.hash)
   deny("externally pinned v225 receipt predecessor mismatch");
  if(this.db.prepare("SELECT 1 FROM v225_quarantine WHERE singleton=1").get())
   deny("signed recovery publication quarantine persists");
 }
 async retrieve(config,publicationId,trust,anchors,send=fetchReceipt){
  this._preflight(trust,anchors);
  const nonce=randomBytes(32).toString("hex");
  const {identity}=endpoint(config,publicationId,nonce);
  if(!keys(trust).has(identity.witnessId))deny("untrusted remote recovery source");
  if(this.db.prepare("SELECT 1 FROM v226_retrievals WHERE spki_pin=? AND witness_id<>?")
   .get(identity.spkiPin,identity.witnessId))
   deny("independent recovery sources cannot share a pinned TLS key");
  // Reserving before the GET intentionally leaves UNCERTAIN when I/O fails.
  this.db.prepare("INSERT INTO v226_retrievals VALUES(?,?,?,?,'UNCERTAIN',NULL,NULL,NULL,NULL)")
   .run(nonce,publicationId,identity.witnessId,identity.spkiPin);
  const raw=await send(config,publicationId,nonce);
  if(typeof raw!=="string"||Buffer.byteLength(raw)>32768)
   deny("invalid remote recovery response size");
  let reply;
  try{reply=JSON.parse(raw);}catch{deny("malformed remote recovery JSON");}
  verifyResponse(reply,trust,identity.witnessId,publicationId,nonce);
  const event=this.registry.receive(reply.packet,trust,anchors.v225,
    anchors.v224,anchors.v223,anchors.v222,anchors.receiptTrust,anchors.pins);
  const outcome=event.verdict==="SIGNED_RECOVERY_PUBLICATION_SPLIT_VIEW_QUARANTINED"?
    "QUARANTINED":"VERIFIED";
  this.db.prepare(`UPDATE v226_retrievals
   SET outcome=?,packet_json=?,proof_json=?,proof_signature=?,result_event_hash=?
   WHERE challenge=? AND outcome='UNCERTAIN'`)
   .run(outcome,JSON.stringify(reply.packet),JSON.stringify(reply.proof),
    reply.signature,event.hash,nonce);
  return Object.freeze({verdict:"SIGNED_RECOVERY_RECEIPT_READBACK_ARCHIVED_ONLY",
   challenge:nonce,outcome,authorization:"DENY"});
 }
 audit(challenge,trust,anchors){
  this._pins(anchors);
  const row=this.db.prepare("SELECT * FROM v226_retrievals WHERE challenge=?").get(hex(challenge));
  if(!row)deny("unrecognized remote recovery challenge");
  if(row.outcome==="UNCERTAIN")return Object.freeze({
   verdict:"REMOTE_RECOVERY_RETRIEVAL_INDETERMINATE",authorization:"DENY"});
  this.registry._sourceSeparation(trust,anchors.receiptTrust);
  this.registry._chain(anchors.v224,anchors.v223,anchors.v222,anchors.receiptTrust,anchors.pins);
  const reply={packet:JSON.parse(row.packet_json),proof:JSON.parse(row.proof_json),
   signature:row.proof_signature};
  verifyResponse(reply,trust,row.witness_id,row.publication_id,challenge);
  const event=this.db.prepare("SELECT * FROM v225_events WHERE event_hash=?").get(row.result_event_hash);
  if(!event||event.packet_json!==JSON.stringify(reply.packet)||
     event.event_type!==(row.outcome==="QUARANTINED"?"CONFLICT":"RECEIPT"))
   deny("remote recovery evidence not bound to historical receipt event");
  if(row.outcome==="QUARANTINED"&&
     !this.db.prepare("SELECT 1 FROM v225_quarantine WHERE singleton=1").get())
   deny("durable recovery split-view quarantine removed");
  return Object.freeze({verdict:"SIGNED_REMOTE_RECOVERY_RECEIPT_REPLAY_VERIFIED_ONLY",
   outcome:row.outcome,authorization:"DENY"});
 }
}
module.exports={DOMAIN,endpoint,proofBytes,verifyResponse,fetchReceipt,RemoteRecoveryRetriever};
