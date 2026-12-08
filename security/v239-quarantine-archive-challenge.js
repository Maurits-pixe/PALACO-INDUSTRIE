"use strict";
const {createHash,createPublicKey,randomBytes,verify}=require("node:crypto");
const {performance}=require("node:perf_hooks");
const custody=require("./v238-independent-quarantine-custody");
const DOMAIN="PALACO-INDUSTRIE/v239/quarantine-archive-challenge/1";
const MAX_BYTES=128000000;
function deny(s){throw new Error("DENY: "+s);}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function responsePayload(c,custodianId){
 exact(c,["domain","archiveId","nonce","checkpointTip","receiptTip","custodianPin","artifactDigest","artifactBytes"]);
 if(c.domain!==DOMAIN||!Number.isSafeInteger(c.artifactBytes)||c.artifactBytes<1||c.artifactBytes>MAX_BYTES)deny("invalid challenge bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"RESPONSE",id(c.archiveId),digest(c.nonce),digest(c.checkpointTip),digest(c.receiptTip),digest(c.custodianPin),digest(c.artifactDigest),c.artifactBytes,id(custodianId)]));
}
// Caller supplies independently authenticated anchors and retrieved buffers.
// No network retrieval, remote retention or durable nonce registry is implied.
function createArchiveChallenge(archiveId,chain,receipts,artifacts,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,checkpointTip,custodianPin,receiptTip,ttlMs=30000){
 if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>60000)deny("invalid challenge lifetime");
 custody.verifyCustody(archiveId,chain,receipts,artifacts,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,checkpointTip,custodianPin,receiptTip);
 const artifact=artifacts[artifacts.length-1];
 const challenge=Object.freeze({domain:DOMAIN,archiveId,nonce:randomBytes(32).toString("hex"),checkpointTip,receiptTip,custodianPin,artifactDigest:artifact.digest,artifactBytes:artifact.bytes});
 responsePayload(challenge,custodians[0].id);
 const keys=new Map(custodians.map(p=>[p.id,createPublicKey(p.publicKeyPem)]));
 const deadline=performance.now()+ttlMs;let consumed=false;
 function complete(responses){
 if(consumed)deny("challenge already consumed");consumed=true;
 if(performance.now()>=deadline)deny("challenge expired");
 if(!Array.isArray(responses)||responses.length!==2)deny("two custody responses required");
 const seen=new Set();
 for(const r of responses){
 exact(r,["custodianId","signature","artifact"]);
 const k=keys.get(r.custodianId);
 if(!k||seen.has(r.custodianId))deny("untrusted or duplicate custodian");
 if(!Buffer.isBuffer(r.artifact)||r.artifact.length!==challenge.artifactBytes)deny("artifact size mismatch");
 if(createHash("sha256").update(r.artifact).digest("hex")!==challenge.artifactDigest)deny("artifact digest mismatch");
 if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))deny("invalid signature encoding");
 const sig=Buffer.from(r.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==r.signature||!verify(null,responsePayload(challenge,r.custodianId),k,sig))deny("custody response signature mismatch");
 seen.add(r.custodianId);
 }
 if(performance.now()>=deadline)deny("challenge expired");
 return Object.freeze({verdict:"FRESH_SIGNED_QUARANTINE_ARTIFACT_RESPONSES_ONLY",responsesChecked:seen.size,artifactDigest:challenge.artifactDigest,receiptTip:challenge.receiptTip,actualExternalRetentionVerified:false,durableConsumptionRecorded:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }
 return Object.freeze({challenge,complete});
}
module.exports={DOMAIN,MAX_BYTES,responsePayload,createArchiveChallenge};
