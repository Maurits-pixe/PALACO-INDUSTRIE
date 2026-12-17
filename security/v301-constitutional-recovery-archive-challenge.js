"use strict";
const {createHash,createPublicKey,randomBytes,verify}=require("node:crypto");
const {performance}=require("node:perf_hooks");
const custody=require("./v300-independent-constitutional-recovery-archive-custody");
const quarantine=require("./v298-constitutional-recovery-conflict-quarantine");
const DOMAIN="PALACO-INDUSTRIE/v301/constitutional-recovery-archive-challenge/1";
const MAX_BYTES=128000000;
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(x))deny("invalid identity");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid challenge record");}
function responsePayload(c,custodianId){
 exact(c,["domain","policy","nonce","checkpointTip","receiptTip","custodianPin","artifactDigest","artifactBytes","artifactSequence"]);
 if(c.domain!==DOMAIN||!Number.isSafeInteger(c.artifactBytes)||c.artifactBytes<1||c.artifactBytes>MAX_BYTES||!Number.isSafeInteger(c.artifactSequence)||c.artifactSequence<1||c.artifactSequence>1000)deny("invalid challenge bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"RESPONSE",hex(c.policy),hex(c.nonce),hex(c.checkpointTip),hex(c.receiptTip),hex(c.custodianPin),c.artifactSequence,hex(c.artifactDigest),c.artifactBytes,id(custodianId)]));
}
// One historical artifact per challenge. No network or durable consumption is implied.
function createChallenge(p,attestors,attestorPin,chain,checkpointTip,custodians,custodianPin,receipts,artifacts,receiptTip,artifactSequence=artifacts?.length,ttlMs=30000){
 if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>60000)deny("invalid challenge lifetime");
 const q=structuredClone(p),a=structuredClone(attestors),cs=structuredClone(chain),ks=structuredClone(custodians),rs=structuredClone(receipts),ms=structuredClone(artifacts);
 custody.verifyCustody(q,a,attestorPin,cs,checkpointTip,ks,custodianPin,rs,ms,receiptTip);
 if(!Number.isSafeInteger(artifactSequence)||artifactSequence<1||artifactSequence>ms.length)deny("invalid historical artifact sequence");
 const m=ms[artifactSequence-1],challenge=Object.freeze({domain:DOMAIN,policy:quarantine.policy(q),nonce:randomBytes(32).toString("hex"),checkpointTip,receiptTip,custodianPin,artifactSequence,artifactDigest:m.digest,artifactBytes:m.bytes});
 responsePayload(challenge,ks[0].id);
 const keys=new Map(ks.map(k=>[k.id,createPublicKey(k.publicKeyPem)]));
 const deadline=performance.now()+ttlMs;let consumed=false;
 function complete(responses){
 if(consumed)deny("challenge already consumed");consumed=true;
 if(performance.now()>=deadline)deny("challenge expired");
 if(!Array.isArray(responses)||responses.length!==2)deny("two custody responses required");
 const seen=new Set(),proof=[];
 for(const r of responses){
 exact(r,["custodianId","signature","artifact"]);
 const key=keys.get(r.custodianId);
 if(!key||seen.has(r.custodianId))deny("untrusted or duplicate custodian");
 if(!Buffer.isBuffer(r.artifact)||r.artifact.length!==challenge.artifactBytes)deny("artifact size mismatch");
 // Copy before hashing; shared caller buffers cannot change the measured bytes afterwards.
 if(r.artifact.buffer instanceof SharedArrayBuffer)deny("shared artifact buffer unsupported");
 const bytes=Buffer.from(r.artifact);
 if(createHash("sha256").update(bytes).digest("hex")!==challenge.artifactDigest)deny("artifact digest mismatch");
 if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))deny("invalid signature encoding");
 const sig=Buffer.from(r.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==r.signature||!verify(null,responsePayload(challenge,r.custodianId),key,sig))deny("custody response signature mismatch");
 seen.add(r.custodianId);proof.push(Object.freeze({custodianId:r.custodianId,signature:sig.toString("base64")}));
 if(performance.now()>=deadline)deny("challenge expired");
 }
 return Object.freeze({verdict:"FRESH_SIGNED_CONSTITUTIONAL_ARCHIVE_RESPONSES_ONLY",responsesChecked:seen.size,responseEvidence:Object.freeze(proof.sort((a,b)=>a.custodianId<b.custodianId?-1:1)),artifactSequence:challenge.artifactSequence,artifactDigest:challenge.artifactDigest,receiptTip:challenge.receiptTip,artifactBytesVerified:true,independentCustodianPossessionVerified:false,actualExternalRetentionVerified:false,externalAnchorIndependentlyAuthenticated:false,durableConsumptionRecorded:false,authenticatedTransportVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }
 return Object.freeze({challenge,complete});
}
module.exports={DOMAIN,MAX_BYTES,responsePayload,createChallenge};
