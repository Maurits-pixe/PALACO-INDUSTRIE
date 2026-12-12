"use strict";
const https=require("node:https"),tls=require("node:tls");
const {createHash,X509Certificate}=require("node:crypto");
const {performance}=require("node:perf_hooks");
const {responsePayload,MAX_BYTES}=require("./v221-independent-custody-challenge-response");
const {DurableCustodyChallengeRegistry}=require("./v222-durable-custody-challenge-registry");
const {resolvePublicIPv4,pinnedLookup,validateIndependentAnswers}=require("./v224-network-egress-guard");
const {assertSocketPeer}=require("./v225-authenticated-socket-peer");
const {validateResponseHeaders,createArtifactAccumulator}=require("./v226-adversarial-transport-verification");
const {recordRejectedTransport}=require("./v228-transport-incident-reconciliation");
const {NetworkIncidentRegistry}=require("./v227-durable-network-incident-registry");
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(s){throw new Error("DENY: "+s);}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid endpoint record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected endpoint fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data endpoint field");}
}
function normalizeEndpoint(endpoint){
 exact(endpoint,["custodianId","url","spkiSha256"]);
 if(typeof endpoint.custodianId!=="string"||!ID.test(endpoint.custodianId)||typeof endpoint.spkiSha256!=="string"||!HEX.test(endpoint.spkiSha256)||typeof endpoint.url!=="string"||endpoint.url.length>2048)deny("invalid endpoint configuration");
 let u;try{u=new URL(endpoint.url);}catch{deny("invalid endpoint URL");}
 if(u.protocol!=="https:"||u.username||u.password||u.hash||u.search||u.port&&u.port!=="443"||u.href!==endpoint.url||!u.hostname.includes(".")||u.hostname.endsWith(".")||require("node:net").isIP(u.hostname))deny("noncanonical HTTPS endpoint");
 return Object.freeze({custodianId:endpoint.custodianId,url:u.href,hostname:u.hostname,spkiSha256:endpoint.spkiSha256});
}
function certificatePin(raw){
 return createHash("sha256").update(new X509Certificate(raw).publicKey.export({type:"spki",format:"der"})).digest("hex");
}
function checkCertificate(host,cert,pin){
 const error=tls.checkServerIdentity(host,cert);if(error)return error;
 try{if(certificatePin(cert.raw)!==pin)return new Error("DENY: SPKI pin mismatch");}catch{return new Error("DENY: invalid peer certificate");}
}
function retrieve(endpoint,challenge,timeoutMs,address){
 const payload=Buffer.from(JSON.stringify(challenge),"utf8");
 return new Promise((resolve,reject)=>{
 let settled=false,req,timer;
 const finish=(error,value)=>{if(settled)return;settled=true;clearTimeout(timer);if(error){if(req)req.destroy();reject(error);}else resolve(value);};
 try{
 req=https.request(endpoint.url,{method:"POST",family:4,autoSelectFamily:false,lookup:pinnedLookup(endpoint.hostname,address),agent:false,rejectUnauthorized:true,minVersion:"TLSv1.2",checkServerIdentity:(host,cert)=>checkCertificate(host,cert,endpoint.spkiSha256),headers:{"content-type":"application/json","content-length":payload.length,"accept":"application/octet-stream","accept-encoding":"identity"}},res=>{
 try{
 assertSocketPeer(res.socket,address);
 const sig=validateResponseHeaders(res,challenge,endpoint.custodianId);
 const accumulator=createArtifactAccumulator(challenge);
 res.on("data",chunk=>{if(settled)return;try{accumulator.push(chunk);}catch(e){finish(e);}});
 res.on("error",finish);res.on("aborted",()=>finish(new Error("DENY: response aborted")));
 res.on("end",()=>{if(settled)return;try{finish(null,{custodianId:endpoint.custodianId,signature:sig,artifact:accumulator.finish(res.complete,res.rawTrailers)});}catch(e){finish(e);}});
 }catch(e){finish(e);}
 });
 req.on("socket",socket=>{socket.once("secureConnect",()=>{try{assertSocketPeer(socket,address);}catch(e){finish(e);}});});
 req.on("error",finish);
 timer=setTimeout(()=>finish(new Error("DENY: transport deadline exceeded")),timeoutMs);
 req.end(payload);
 }catch(e){finish(e);}
 });
}
// Endpoints and SPKI pins are trusted operator configuration, never evidence-supplied.
// IPv4 resolution is pinned to the socket; deployment firewall remains required.
// The caller authenticates the artifact manifest and v220 trust anchors separately.
async function retrieveIndependentCustody(registry,issueArgs,endpoints,timeoutMs=10000,incidentContext){
 if(!(registry instanceof DurableCustodyChallengeRegistry)||!Array.isArray(issueArgs)||!Array.isArray(endpoints)||endpoints.length!==2||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>30000)deny("invalid transport configuration");
 const eps=endpoints.map(normalizeEndpoint);
 if(eps[0].custodianId===eps[1].custodianId||eps[0].hostname===eps[1].hostname||eps[0].spkiSha256===eps[1].spkiSha256)deny("non-independent endpoints");
 const pins=issueArgs[7];
 if(!Array.isArray(pins)||pins.length!==2||eps.some(e=>!pins.some(p=>p.id===e.custodianId)))deny("endpoint not bound to custody roster");
 if(!incidentContext||!(incidentContext.registry instanceof NetworkIncidentRegistry)||typeof incidentContext.externalHead!=="string"||!HEX.test(incidentContext.externalHead)||!Number.isSafeInteger(incidentContext.externalCount)||incidentContext.externalCount<0)deny("anchored incident context required");
 const incidentRegistry=incidentContext.registry,externalHead=incidentContext.externalHead,externalCount=incidentContext.externalCount;
 const session=registry.issue(...issueArgs);
 const start=performance.now();
 try{
 responsePayload(session.challenge,eps[0].custodianId);
 let dnsTimer;
 const addresses=await Promise.race([
 Promise.all(eps.map(e=>resolvePublicIPv4(e.hostname))),
 new Promise((_,reject)=>{dnsTimer=setTimeout(()=>reject(new Error("DENY: DNS deadline exceeded")),timeoutMs);})
 ]).finally(()=>clearTimeout(dnsTimer));
 const selected=validateIndependentAnswers(...addresses);
 const remaining=Math.floor(timeoutMs-(performance.now()-start));
 if(remaining<1)deny("transport deadline exceeded during DNS");
 const outcomes=await Promise.allSettled(eps.map((e,i)=>retrieve(e,session.challenge,remaining,selected[i])));
 if(outcomes.some(o=>o.status!=="fulfilled")||performance.now()-start>timeoutMs)deny("custody transport failed or expired");
 return Object.freeze({...session.complete(outcomes.map(o=>o.value)),transportResponsesChecked:2,authorization:"DENY",releaseAllowed:false});
 }catch(e){
 // Burn issued nonce even after a transport failure. A successful prior
 // consumption cannot be reversed. Never return verification on failure.
 try{session.complete([]);}catch{}
 try{recordRejectedTransport(registry,incidentRegistry,session.challenge,externalHead,externalCount);}
 catch(recordError){throw new Error("DENY: transport failed and incident reconciliation failed",{cause:recordError});}
 throw new Error("DENY: transport rejected; incident recorded",{cause:e});
 }
}
module.exports={normalizeEndpoint,certificatePin,checkCertificate,retrieveIndependentCustody};
