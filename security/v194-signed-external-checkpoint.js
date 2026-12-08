"use strict";
// PALACO INDUSTRIE v194: independently signed checkpoint attestations.
// Signed evidence is NOT authority to issue a P.P. identifier.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {ConcurrencyAssurance}=require("./v192-concurrency-assurance");
const DOMAIN="PALACO-INDUSTRIE/v194/external-head-attestation/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function isObject(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function integer(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence or epoch");return x;}
function payload(checkpoint){
 if(!isObject(checkpoint)||checkpoint.domain!==DOMAIN)deny("invalid attestation domain");
 const {registryId,sequence,headDigest,epoch}=checkpoint;
 return Buffer.from(JSON.stringify([DOMAIN,id(registryId),integer(sequence),digest(headDigest),integer(epoch)]),"utf8");
}
function checkTrust(trust){
 if(!isObject(trust)||!Array.isArray(trust.keys)||trust.keys.length<2||trust.keys.length>32||
    !isObject(trust.floor)||!Number.isSafeInteger(trust.floor.sequence)||trust.floor.sequence<0)
    deny("invalid external trust policy");
 id(trust.registryId);digest(trust.floor.digest);
 const keys=new Map(),fingerprints=new Set();
 for(const entry of trust.keys){
   if(!isObject(entry)||typeof entry.publicKeyPem!=="string"||entry.publicKeyPem.length>4096)
     deny("invalid trust key");
   const keyId=id(entry.id);
   if(keys.has(keyId))deny("duplicate trust key id");
   const start=integer(entry.validFromEpoch);
   const revoked=entry.revokedAtEpoch===null?null:integer(entry.revokedAtEpoch);
   if(revoked!==null&&revoked<start)deny("invalid revocation interval");
   let publicKey;
   try{publicKey=createPublicKey(entry.publicKeyPem);}catch{deny("malformed trusted key");}
   if(publicKey.asymmetricKeyType!=="ed25519")deny("non-Ed25519 trust key");
   const fingerprint=createHash("sha256").update(publicKey.export({format:"der",type:"spki"})).digest("hex");
   if(fingerprints.has(fingerprint))deny("same signer key repeated under another ID");
   fingerprints.add(fingerprint);
   keys.set(keyId,{publicKey,start,revoked});
 }
 return keys;
}
function verifyCheckpoint(checkpoint,trust){
 const bytes=payload(checkpoint);
 const keys=checkTrust(trust);
 if(checkpoint.registryId!==trust.registryId)deny("checkpoint registry identity mismatch");
 if(checkpoint.sequence<trust.floor.sequence||
    (checkpoint.sequence===trust.floor.sequence&&checkpoint.headDigest!==trust.floor.digest))
   deny("checkpoint rollback against trusted floor");
 if(checkpoint.sequence===0&&checkpoint.headDigest!==trust.floor.digest)
   deny("genesis checkpoint mismatch");
 if(!Array.isArray(checkpoint.signatures)||checkpoint.signatures.length<2||checkpoint.signatures.length>32)
   deny("two independent signatures required");
 const seen=new Set();
 for(const receipt of checkpoint.signatures){
   if(!isObject(receipt))deny("invalid signature record");
   const signer=id(receipt.signerId);
   if(seen.has(signer))deny("duplicate signer receipt");
   seen.add(signer);
   const key=keys.get(signer);
   if(!key)deny("untrusted checkpoint signer");
   if(checkpoint.epoch<key.start||(key.revoked!==null&&checkpoint.epoch>=key.revoked))
     deny("revoked or not-yet-active signer");
   if(typeof receipt.signature!=="string"||! /^[A-Za-z0-9+/]{86}==$/.test(receipt.signature))
     deny("invalid Ed25519 signature encoding");
   const signature=Buffer.from(receipt.signature,"base64");
   if(signature.length!==64||signature.toString("base64")!==receipt.signature)
     deny("noncanonical signature encoding");
   if(!verify(null,bytes,key.publicKey,signature))deny("signature mismatch");
 }
 return Object.freeze({verdict:"INDEPENDENT_CHECKPOINT_EVIDENCE_ONLY",
   registryId:checkpoint.registryId,sequence:checkpoint.sequence,
   digest:checkpoint.headDigest,epoch:checkpoint.epoch,witnesses:seen.size,
   authorization:"DENY"});
}
function auditWithCheckpoint(registry,checkpoint,trust){
 if(!(registry instanceof ConcurrencyAssurance))deny("invalid local register");
 const proof=verifyCheckpoint(checkpoint,trust);
 if(registry.registerId!==proof.registryId)deny("local register identity mismatch");
 const audit=registry.audit(proof.digest);
 if(audit.sequence!==proof.sequence)deny("signed sequence does not match local register");
 return Object.freeze({verdict:"SIGNED_CHECKPOINT_AUDIT_ONLY",sequence:proof.sequence,
   digest:proof.digest,witnesses:proof.witnesses,authorization:"DENY"});
}
function recordWithCheckpoint(registry,requestId,intentDigest,checkpoint,trust){
 // Authenticate checkpoint independently before committing a CAS transition.
 // A new signed checkpoint must be obtained externally before another write.
 const audit=auditWithCheckpoint(registry,checkpoint,trust);
 const result=registry.record(requestId,intentDigest,audit.digest);
 return Object.freeze({verdict:"SIGNED_PREDECESSOR_INTENT_ONLY",
   sequence:result.sequence,digest:result.digest,predecessor:audit.digest,
   authorization:"DENY"});
}
module.exports={DOMAIN,payload,verifyCheckpoint,auditWithCheckpoint,recordWithCheckpoint};
