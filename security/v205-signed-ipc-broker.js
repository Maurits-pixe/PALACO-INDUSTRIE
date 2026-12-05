"use strict";
// PALACO INDUSTRIE v205: authenticated, replay-checked IPC broker worker.
// Prototype transport only: OS file ACLs and exclusive process credentials
// must be provisioned outside this module before production use.
const fs=require("node:fs");
const {createHash,createPublicKey,verify}=require("node:crypto");
const {DurableNonceRegistry}=require("./v200-durable-recipient-nonce");
const {MandatorySnapshotGate}=require("./v202-mandatory-snapshot-gate");
const {makeWriterFacade}=require("./v204-pinned-writer-facade");
const DOMAIN="PALACO-INDUSTRIE/v205/signed-writer-ipc/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid request identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid trigger pin");return x;}
function object(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function requestBytes(request){
 if(!object(request)||request.domain!==DOMAIN)deny("invalid IPC domain");
 const requestId=id(request.requestId),operation=request.operation;
 if(!["inspect","issue","consume","reconcile"].includes(operation))
  deny("unsupported IPC command");
 if(!object(request.body)||!Array.isArray(request.body.history?.entries)||
    !object(request.body.trust)||!object(request.body.pin))deny("invalid IPC evidence payload");
 if(operation==="issue"||operation==="consume"){
  if(!Array.isArray(request.body.args)||request.body.args.length!==5)
    deny("invalid IPC arguments");
 }else if(request.body.args!==undefined)deny("unnecessary IPC arguments");
 const raw=JSON.stringify([DOMAIN,"REQUEST",requestId,operation,request.body]);
 if(Buffer.byteLength(raw)>3000000)deny("oversized IPC request");
 return Buffer.from(raw,"utf8");
}
function signerKey(pem){
 if(typeof pem!=="string"||pem.length>4096)deny("invalid configured caller key");
 let key;
 try{key=createPublicKey(pem);}catch{deny("malformed configured caller key");}
 if(key.asymmetricKeyType!=="ed25519")deny("caller key must be Ed25519");
 return key;
}
function verifyRequest(request,signature,callerPublicKeyPem){
 const bytes=requestBytes(request),key=signerKey(callerPublicKeyPem);
 if(typeof signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(signature))
  deny("invalid IPC signature encoding");
 const sig=Buffer.from(signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==signature||
    !verify(null,bytes,key,sig))deny("IPC authentication failed");
 return Object.freeze({requestId:request.requestId,operation:request.operation});
}
class SignedWriterBroker{
 constructor(config){
  if(!object(config)||typeof config.dbFile!=="string"||
     typeof config.registerId!=="string")deny("invalid broker configuration");
  this.key=signerKey(config.callerPublicKeyPem);
  this.callerPublicKeyPem=config.callerPublicKeyPem;
  this.registry=new DurableNonceRegistry(config.dbFile);
  try{
   this.gate=new MandatorySnapshotGate(this.registry,id(config.registerId));
   this.facade=makeWriterFacade(this.gate,digest(config.trustedTriggerPin));
   this.db=this.registry.db;
   this.db.exec(`CREATE TABLE IF NOT EXISTS v205_ipc_receipts(
     request_id TEXT PRIMARY KEY,operation TEXT NOT NULL,request_hash TEXT NOT NULL
   );`);
  }catch(e){this.registry.close();throw e;}
 }
 close(){this.registry.close();}
 process(packet){
  if(!object(packet))deny("invalid IPC packet");
  const {request,signature}=packet,checked=verifyRequest(request,signature,this.callerPublicKeyPem);
  const bytes=requestBytes(request);
  // One-time request IDs are committed BEFORE running the v202 operation.
  // Even failed or interrupted attempts remain burned across process restarts.
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v205_ipc_receipts WHERE request_id=?")
     .get(checked.requestId))deny("IPC replay rejected");
   this.db.prepare("INSERT INTO v205_ipc_receipts VALUES(?,?,?)").run(
    checked.requestId,checked.operation,createHash("sha256").update(bytes).digest("hex"));
   this.db.exec("COMMIT");
  }catch(e){this.db.exec("ROLLBACK");throw e;}
  const {history,trust,pin,args}=request.body;
  let result;
  if(checked.operation==="inspect")result=this.facade.inspect(history,trust,pin);
  else if(checked.operation==="reconcile")result=this.facade.reconcile(history,trust,pin);
  else result=this.facade[checked.operation](args,history,trust,pin);
  return Object.freeze({requestId:checked.requestId,
   verdict:result.verdict,authorization:"DENY",eventId:result.eventId??null,
   sequence:result.sequence??null});
 }
}
function startWorker(configFile){
 if(typeof process.send!=="function")deny("IPC channel unavailable");
 if(typeof configFile!=="string"||configFile.length>1024)deny("invalid broker config path");
 const raw=fs.readFileSync(configFile,"utf8");
 if(Buffer.byteLength(raw)>10000)deny("oversized broker configuration");
 const broker=new SignedWriterBroker(JSON.parse(raw));
 process.on("message",packet=>{
  let reply;
  try{reply={ok:true,result:broker.process(packet)};}
  catch(e){reply={ok:false,error:String(e.message).slice(0,200),authorization:"DENY"};}
  process.send?.(reply);
 });
 process.on("disconnect",()=>{broker.close();process.exit(0);});
 process.send({ready:true,authorization:"DENY"});
}
if(require.main===module)startWorker(process.argv[2]);
module.exports={DOMAIN,requestBytes,verifyRequest,SignedWriterBroker,startWorker};
