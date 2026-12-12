"use strict";
const {createHash,createPublicKey,randomBytes,verify}=require("node:crypto");
const {performance}=require("node:perf_hooks");
const {verifyCustodyReceipts}=require("./v220-independent-external-incident-custody");
const DOMAIN="PALACO-INDUSTRIE/v221/custody-challenge/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const MAX_BYTES=8000000;
function deny(s){throw new Error("DENY: "+s);}
function hash(b){return createHash("sha256").update(b).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function responsePayload(challenge,custodianId){
 exact(challenge,["domain","archiveId","nonce","custodyDigest","checkpointDigest","artifactDigest","artifactBytes"]);
 if(challenge.domain!==DOMAIN||!Number.isSafeInteger(challenge.artifactBytes)||challenge.artifactBytes<1||challenge.artifactBytes>MAX_BYTES)deny("invalid artifact size or domain");
 return Buffer.from(JSON.stringify([DOMAIN,"RESPONSE",id(challenge.archiveId),digest(challenge.nonce),digest(challenge.custodyDigest),digest(challenge.checkpointDigest),digest(challenge.artifactDigest),challenge.artifactBytes,id(custodianId)]));
}
// expectedArtifactDigest and expectedArtifactBytes require a separately
// authenticated manifest; v220 receipts do not themselves bind file bytes.
// The caller supplies retrieved bytes, not a network transport or a URL.
// This session is single-use in memory, not a durable replay registry.
function createCustodyChallenge(archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,receipts,custodianPins,receiptTip,forbidden,expectedArtifactDigest,expectedArtifactBytes,ttlMs=30000){
 const checked=verifyCustodyReceipts(archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,receipts,custodianPins,receiptTip,forbidden);
 if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>60000)deny("invalid challenge lifetime");
 const challenge=Object.freeze({domain:DOMAIN,archiveId,nonce:randomBytes(32).toString("hex"),custodyDigest:checked.custodyDigest,checkpointDigest:checked.checkpointDigest,artifactDigest:digest(expectedArtifactDigest),artifactBytes:expectedArtifactBytes});
 responsePayload(challenge,custodianPins[0].id);
 const keys=new Map(custodianPins.map(p=>[p.id,createPublicKey(p.publicKeyPem)]));
 const deadline=performance.now()+ttlMs;
 let consumed=false;
 function complete(responses){
 if(consumed)deny("challenge already consumed");
 consumed=true;
 if(performance.now()>=deadline)deny("challenge expired");
 if(!Array.isArray(responses)||responses.length!==2)deny("two custody responses required");
 const seen=new Set();
 for(const r of responses){
 exact(r,["custodianId","signature","artifact"]);
 const key=keys.get(r.custodianId);
 if(!key||seen.has(r.custodianId))deny("untrusted or duplicate custodian");
 if(!Buffer.isBuffer(r.artifact)||r.artifact.length!==challenge.artifactBytes)deny("artifact size mismatch");
 if(hash(r.artifact)!==challenge.artifactDigest)deny("artifact digest mismatch");
 if(typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))deny("invalid signature encoding");
 const sig=Buffer.from(r.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==r.signature||!verify(null,responsePayload(challenge,r.custodianId),key,sig))deny("custody response signature mismatch");
 seen.add(r.custodianId);
 }
 if(performance.now()>=deadline)deny("challenge expired");
 return Object.freeze({verdict:"FRESH_SIGNED_CUSTODY_ARTIFACT_RESPONSES_ONLY",responsesChecked:seen.size,artifactDigest:challenge.artifactDigest,custodyDigest:checked.custodyDigest,actualExternalRetentionVerified:false,authorization:"DENY",releaseAllowed:false});
 }
 return Object.freeze({challenge,complete});
}
module.exports={DOMAIN,MAX_BYTES,responsePayload,createCustodyChallenge};
