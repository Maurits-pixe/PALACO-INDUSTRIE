"use strict";
// PALACO INDUSTRIE v206: fail-closed recovery register and signed responses.
// Recovery provides evidence of outcome status, NEVER automatic execution/retry.
const {createHash,createPrivateKey,createPublicKey,sign,verify,timingSafeEqual}=require("node:crypto");
const {SignedWriterBroker,verifyRequest,requestBytes}=require("./v205-signed-ipc-broker");
const DOMAIN="PALACO-INDUSTRIE/v206/recovery-and-signed-response/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function hash(v){return createHash("sha256").update(v).digest("hex");}
function object(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function canonicalSignature(s){
 if(typeof s!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s))deny("invalid signature encoding");
 const raw=Buffer.from(s,"base64");
 if(raw.length!==64||raw.toString("base64")!==s)deny("noncanonical signature");
 return raw;
}
function privateKey(pem){
 if(typeof pem!=="string"||pem.length>6000)deny("missing protected broker signing key");
 let key;
 try{key=createPrivateKey(pem);}catch{deny("malformed broker signing key");}
 if(key.asymmetricKeyType!=="ed25519")deny("broker key must be Ed25519");
 return key;
}
function responseBytes(response){
 if(!object(response)||response.domain!==DOMAIN)deny("invalid broker response domain");
 const requestId=id(response.requestId),challenge=id(response.challenge);
 const requestHash=digest(response.requestHash);
 if(!["CONFIRMED","DENIED","INDETERMINATE"].includes(response.status))
  deny("invalid broker response status");
 if(typeof response.detail!=="string"||response.detail.length>160)
  deny("invalid broker response detail");
 if(response.authorization!=="DENY")deny("unexpected broker authority");
 return Buffer.from(JSON.stringify([DOMAIN,"BROKER_RESPONSE",requestId,challenge,
  requestHash,response.status,response.detail,"DENY"]),"utf8");
}
function verifyResponse(envelope,expected,brokerPublicKeyPem){
 if(!object(envelope)||!object(expected))deny("invalid response envelope");
 const response=envelope.response;
 if(!object(response)||response.requestId!==id(expected.requestId)||
    response.challenge!==id(expected.challenge)||
    response.requestHash!==digest(expected.requestHash))
   deny("response request or challenge binding mismatch");
 if(typeof brokerPublicKeyPem!=="string"||brokerPublicKeyPem.length>4096)
  deny("invalid broker trust key");
 let key;
 try{key=createPublicKey(brokerPublicKeyPem);}catch{deny("malformed broker trust key");}
 if(key.asymmetricKeyType!=="ed25519"||
    !verify(null,responseBytes(response),key,canonicalSignature(envelope.signature)))
  deny("broker response authentication failed");
 return Object.freeze({verdict:"SIGNED_BROKER_OUTCOME_EVIDENCE_ONLY",
  requestId:response.requestId,status:response.status,authorization:"DENY"});
}
function recoveryBytes(requestId,challenge){
 return Buffer.from(JSON.stringify([DOMAIN,"RECOVERY_QUERY",id(requestId),id(challenge)]),"utf8");
}
class RecoveryBroker{
 constructor(config){
  if(!object(config))deny("missing broker config");
  this.key=privateKey(config.brokerPrivateKeyPem);
  this.core=new SignedWriterBroker(config);
  this.db=this.core.db;
  try{
   this.db.exec(`CREATE TABLE IF NOT EXISTS v206_recovery(
    request_id TEXT PRIMARY KEY,request_hash TEXT NOT NULL,
    operation TEXT NOT NULL,status TEXT NOT NULL
      CHECK(status IN ('STARTED','CONFIRMED','DENIED')),
    detail TEXT NOT NULL
   );`);
  }catch(e){this.core.close();throw e;}
 }
 close(){this.core.close();}
 stage(packet){
  if(!object(packet))deny("invalid request packet");
  const checked=verifyRequest(packet.request,packet.signature,this.core.callerPublicKeyPem);
  const bytes=requestBytes(packet.request),requestHash=hash(bytes);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v206_recovery WHERE request_id=?")
     .get(checked.requestId)||
     this.db.prepare("SELECT 1 FROM v205_ipc_receipts WHERE request_id=?")
     .get(checked.requestId))deny("durable broker request replay");
   this.db.prepare("INSERT INTO v206_recovery VALUES(?,?,?,'STARTED','AWAITING_RESULT')")
    .run(checked.requestId,requestHash,checked.operation);
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  return Object.freeze({requestId:checked.requestId,requestHash,authorization:"DENY"});
 }
 complete(requestId,status,detail){
  id(requestId);
  if(!["CONFIRMED","DENIED"].includes(status)||typeof detail!=="string"||
     detail.length>160)deny("invalid final outcome");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const updated=this.db.prepare(`UPDATE v206_recovery SET status=?,detail=?
     WHERE request_id=? AND status='STARTED'`).run(status,detail,requestId);
   if(updated.changes!==1)deny("recovery finalization refused");
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 execute(packet,challenge){
  id(challenge);
  const staged=this.stage(packet);
  let status,detail;
  try{
   const result=this.core.process(packet);
   status="CONFIRMED";
   // Do not surface unverifiable success as authorization: all are evidence only.
   detail=result.verdict;
  }catch(e){
   status="DENIED";detail=String(e.message).slice(0,160);
  }
  // An interrupted process between core execution and finalization remains
  // STARTED / INDETERMINATE, not a basis for re-execution.
  this.complete(staged.requestId,status,detail);
  return this.response(staged.requestId,challenge);
 }
 response(requestId,challenge){
  id(requestId);id(challenge);
  const row=this.db.prepare("SELECT * FROM v206_recovery WHERE request_id=?").get(requestId);
  if(!row)deny("unknown recovery request");
  const response={domain:DOMAIN,requestId,challenge,requestHash:digest(row.request_hash),
   status:row.status==="STARTED"?"INDETERMINATE":row.status,
   detail:row.status==="STARTED"?"NO_SAFE_RETRY":row.detail,
   authorization:"DENY"};
  return Object.freeze({response,signature:sign(null,responseBytes(response),this.key).toString("base64")});
 }
 recover(requestId,challenge,signature){
  // The caller must sign the exact recovery challenge. Only trusted caller
  // can obtain a broker-signed status for a previously accepted request.
  if(!verify(null,recoveryBytes(requestId,challenge),this.core.key,
      canonicalSignature(signature)))deny("unauthenticated recovery request");
  return this.response(requestId,challenge);
 }
}
module.exports={DOMAIN,responseBytes,verifyResponse,recoveryBytes,RecoveryBroker};
