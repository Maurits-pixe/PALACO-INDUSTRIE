"use strict";
// v210: fail-closed HTTPS transport for independently signed witness receipts.
// This is client-side delivery evidence, not proof of a remote durable archive.
const https=require("node:https");
const {createHash,X509Certificate,timingSafeEqual}=require("node:crypto");
const {verifyReceipt,receiptBytes}=require("./v209-witness-publication");
const DOMAIN="PALACO-INDUSTRIE/v210/https-witness-transport/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid SHA-256 pin");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function requestBytes(head,publicationId){
 if(!obj(head)||!ID.test(head.registerId)||!Number.isSafeInteger(head.sequence)||
    head.sequence<0||!HEX.test(head.digest))deny("invalid archive checkpoint");
 return Buffer.from(JSON.stringify([DOMAIN,"PUBLISH",head.registerId,head.sequence,
  head.digest,id(publicationId)]),"utf8");
}
function endpoint(config){
 if(!obj(config)||typeof config.url!=="string"||typeof config.caPem!=="string"||
    !config.caPem.includes("BEGIN CERTIFICATE")||config.caPem.length>20000)
   deny("invalid pinned HTTPS witness configuration");
 let url;
 try{url=new URL(config.url);}catch{deny("malformed witness URL");}
 if(url.protocol!=="https:"||!url.hostname||url.username||url.password||
    url.search||url.hash||url.pathname!=="/v1/witness/publish"||
    url.hostname.length>253)deny("untrusted witness HTTPS endpoint");
 if(config.caPem.length===0)deny("untrusted witness TLS certificate");
 return Object.freeze({url,witnessId:id(config.witnessId),
  spkiPin:digest(config.spkiSha256),ca:config.caPem});
}
function peerPin(raw){
 if(!Buffer.isBuffer(raw)||raw.length===0)deny("missing peer certificate");
 const certificate=new X509Certificate(raw);
 return createHash("sha256").update(certificate.publicKey.export({
   type:"spki",format:"der"})).digest("hex");
}
function transport(config,body,timeoutMs=5000){
 const e=endpoint(config);
 if(!Buffer.isBuffer(body)||body.length===0||body.length>65536)
  return Promise.reject(new Error("DENY: invalid publication request payload"));
 if(!Number.isSafeInteger(timeoutMs)||timeoutMs<100||timeoutMs>10000)
  return Promise.reject(new Error("DENY: invalid transport timeout"));
 return new Promise((resolve,reject)=>{
  let completed=false;
  const fail=(err)=>{if(!completed){completed=true;reject(err);}};
  const req=https.request(e.url,{method:"POST",ca:e.ca,rejectUnauthorized:true,
   agent:false,timeout:timeoutMs,maxHeaderSize:4096,
   headers:{"content-type":"application/json","accept":"application/json",
    "content-length":body.length}},res=>{
    if(!res.socket.authorized){res.resume();return fail(new Error("DENY: unauthenticated TLS peer"));}
    let actual;
    try{actual=peerPin(res.socket.getPeerCertificate(true).raw);}catch(err){res.resume();return fail(err);}
    if(!timingSafeEqual(Buffer.from(actual,"hex"),Buffer.from(e.spkiPin,"hex"))){
      res.resume();return fail(new Error("DENY: TLS SPKI pin mismatch"));
    }
    if(res.statusCode!==200){res.resume();return fail(new Error("DENY: unexpected witness HTTP status"));}
    if(res.headers["content-type"]!=="application/json"){
      res.resume();return fail(new Error("DENY: unexpected witness MIME type"));
    }
    if(res.headers.location){res.resume();return fail(new Error("DENY: witness redirect forbidden"));}
    const chunks=[];let total=0;
    res.on("data",chunk=>{
      total+=chunk.length;
      if(total>65536){req.destroy(new Error("DENY: oversized witness response"));return;}
      chunks.push(chunk);
    });
    res.on("error",fail);
    res.on("end",()=>{
      if(completed)return;
      completed=true;resolve(Buffer.concat(chunks).toString("utf8"));
    });
   });
  req.on("timeout",()=>req.destroy(new Error("DENY: witness transport timeout")));
  req.on("error",fail);
  req.end(body);
 });
}
async function publishHead(config,head,publicationId,trust,registry,send=transport){
 const e=endpoint(config);
 if(!registry||typeof registry.receive!=="function"||
    typeof registry.state!=="function")deny("missing durable receipt registry");
 if(registry.state().status==="QUARANTINED")deny("split-view quarantine persists");
 const request=requestBytes(head,publicationId);
 const response=await send(config,request);
 if(typeof response!=="string"||Buffer.byteLength(response)>65536)
  deny("untrusted witness response size");
 let packet;
 try{packet=JSON.parse(response);}catch{deny("invalid witness JSON response");}
 const verified=verifyReceipt(packet,trust);
 if(verified.witnessId!==e.witnessId||verified.registerId!==head.registerId||
    verified.sequence!==head.sequence||verified.digest!==head.digest||
    verified.publicationId!==publicationId)deny("signed witness receipt/request mismatch");
 const outcome=registry.receive(packet,trust);
 return Object.freeze({verdict:outcome.verdict,receiptDigest:verified.receiptDigest,
  witnessId:verified.witnessId,authorization:"DENY"});
}
module.exports={DOMAIN,endpoint,requestBytes,peerPin,transport,publishHead};
