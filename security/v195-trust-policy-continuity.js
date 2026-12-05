"use strict";
// PALACO INDUSTRIE v195 — pinned root and signed trust-policy succession.
// Authority always DENY; no network freshness, real root issuance or P.P. grants.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyCheckpoint}=require("./v194-signed-external-checkpoint");
const DOMAIN="PALACO-INDUSTRIE/v195/policy-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function checkId(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function checkHash(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid hash");return x;}
function int(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid epoch or sequence");return x;}
function normalize(policy){
 if(!obj(policy)||!Array.isArray(policy.keys)||policy.keys.length<2||policy.keys.length>32||
    !obj(policy.floor))deny("invalid policy");
 const registryId=checkId(policy.registryId),seq=int(policy.floor.sequence);
 const floor={sequence:seq,digest:checkHash(policy.floor.digest)};
 const ids=new Set(),fingerprints=new Set();
 const keys=policy.keys.map(k=>{
   if(!obj(k)||typeof k.publicKeyPem!=="string"||k.publicKeyPem.length>4096)
     deny("invalid key record");
   const id=checkId(k.id),validFromEpoch=int(k.validFromEpoch);
   const revokedAtEpoch=k.revokedAtEpoch===null?null:int(k.revokedAtEpoch);
   if(ids.has(id)||revokedAtEpoch!==null&&revokedAtEpoch<validFromEpoch)
     deny("duplicate identity or invalid key interval");
   ids.add(id);
   let pk;
   try{pk=createPublicKey(k.publicKeyPem);}catch{deny("malformed public key");}
   if(pk.asymmetricKeyType!=="ed25519")deny("wrong key algorithm");
   const fingerprint=createHash("sha256").update(pk.export({format:"der",type:"spki"})).digest("hex");
   if(fingerprints.has(fingerprint))deny("reused key under different identity");
   fingerprints.add(fingerprint);
   return {id,publicKeyPem:pk.export({format:"pem",type:"spki"}).toString(),
     validFromEpoch,revokedAtEpoch};
 }).sort((a,b)=>a.id.localeCompare(b.id,"en"));
 return {registryId,floor,keys};
}
function policyDigest(policy){
 return createHash("sha256").update(JSON.stringify([DOMAIN,"POLICY",normalize(policy)])).digest("hex");
}
function transitionPayload(t){
 if(!obj(t)||t.domain!==DOMAIN)deny("invalid transition domain");
 const epoch=int(t.epoch),previousDigest=checkHash(t.previousDigest);
 if(epoch<1)deny("transition epoch zero");
 return Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",epoch,previousDigest,policyDigest(t.policy)]),"utf8");
}
function signaturesValid(signatures,bytes,previous,epoch){
 if(!Array.isArray(signatures)||signatures.length<2||signatures.length>32)
   deny("two predecessor witnesses required");
 const prior=new Map(previous.keys.map(k=>[k.id,k])),seen=new Set();
 for(const sig of signatures){
   if(!obj(sig))deny("invalid witness receipt");
   const signerId=checkId(sig.signerId);
   if(seen.has(signerId))deny("duplicate witness");
   seen.add(signerId);
   const k=prior.get(signerId);
   if(!k||k.validFromEpoch>epoch-1||
      k.revokedAtEpoch!==null&&k.revokedAtEpoch<=epoch-1)
     deny("signer not active in predecessor");
   if(typeof sig.signature!=="string"||! /^[A-Za-z0-9+/]{86}==$/.test(sig.signature))
     deny("signature encoding");
   const bytesSig=Buffer.from(sig.signature,"base64");
   if(bytesSig.length!==64||bytesSig.toString("base64")!==sig.signature)
     deny("noncanonical signature");
   let publicKey;
   try{publicKey=createPublicKey(k.publicKeyPem);}catch{deny("corrupt predecessor key");}
   if(!verify(null,bytes,publicKey,bytesSig))deny("transition signature mismatch");
 }
}
function verifyPolicyHistory(history,pin){
 if(!obj(history)||history.domain!==DOMAIN||!obj(pin)||
    !Array.isArray(history.transitions)||history.transitions.length>10000)
   deny("invalid policy history");
 const original=normalize(history.genesis);
 if(checkHash(pin.genesisDigest)!==policyDigest(original)||
    checkId(pin.registryId)!==original.registryId)deny("externally pinned genesis mismatch");
 if(!obj(pin.floor)||int(pin.floor.sequence)!==original.floor.sequence||
    checkHash(pin.floor.digest)!==original.floor.digest)
   deny("external floor mismatch");
 let current=original,head=policyDigest(original),epoch=0;
 for(const t of history.transitions){
   const bytes=transitionPayload(t),next=normalize(t.policy);
   if(t.epoch!==epoch+1||t.previousDigest!==head||
      next.registryId!==current.registryId)deny("transition sequence, chain or identity mismatch");
   if(next.floor.sequence<current.floor.sequence||
      next.floor.sequence===current.floor.sequence&&next.floor.digest!==current.floor.digest)
     deny("trusted floor rollback or equivocation");
   // Cannot retroactively change an existing signer key or revocation status.
   const old=new Map(current.keys.map(k=>[k.id,k]));
   for(const k of next.keys){
     const prior=old.get(k.id);
     if(!prior) {
       if(k.validFromEpoch<t.epoch)deny("retroactive signer activation");
     } else {
       if(prior.publicKeyPem!==k.publicKeyPem||prior.validFromEpoch!==k.validFromEpoch)
         deny("signer identity/key replacement");
       if(prior.revokedAtEpoch!==null&&k.revokedAtEpoch!==prior.revokedAtEpoch)
         deny("revocation rollback");
       if(prior.revokedAtEpoch===null&&k.revokedAtEpoch!==null&&k.revokedAtEpoch<t.epoch)
         deny("retroactive revocation");
     }
   }
   for(const id of old.keys())if(!next.keys.some(k=>k.id===id))
     deny("removed signer instead of revocation");
   signaturesValid(t.signatures,bytes,current,t.epoch);
   const active=next.keys.filter(k=>k.validFromEpoch<=t.epoch&&
     (k.revokedAtEpoch===null||k.revokedAtEpoch>t.epoch));
   if(active.length<2)deny("insufficient active successor keys");
   current=next;epoch=t.epoch;
   head=createHash("sha256").update(JSON.stringify([DOMAIN,"LINK",head,t.epoch,policyDigest(next)])).digest("hex");
 }
 if(!obj(pin.latest)||int(pin.latest.epoch)!==epoch||
    checkHash(pin.latest.digest)!==head)deny("external latest policy anchor mismatch");
 return Object.freeze({verdict:"POLICY_HISTORY_EVIDENCE_ONLY",
   epoch,digest:head,trust:current,authorization:"DENY"});
}
function policyHead(previousDigest,epoch,policy){
 return createHash("sha256").update(JSON.stringify([
   DOMAIN,"LINK",checkHash(previousDigest),int(epoch),policyDigest(policy)
 ])).digest("hex");
}
function verifyAgainstHistory(checkpoint,history,pin){
 const checked=verifyPolicyHistory(history,pin);
 if(checkpoint.epoch<checked.epoch)deny("checkpoint predates latest revocation policy");
 const proof=verifyCheckpoint(checkpoint,checked.trust);
 return Object.freeze({verdict:"CHECKPOINT_WITH_POLICY_HISTORY_EVIDENCE_ONLY",
   sequence:proof.sequence,digest:proof.digest,policyDigest:checked.digest,
   policyEpoch:checked.epoch,authorization:"DENY"});
}
module.exports={DOMAIN,normalize,policyDigest,transitionPayload,policyHead,
  verifyPolicyHistory,verifyAgainstHistory};
