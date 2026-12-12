"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {reopenAnchored}=require("./v280-parser-recovery-challenge-registry");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-recovery-ledger-reopening-attestation/1";
const FIELDS=Object.freeze(["registryDigest","checkpointDigest","historyHeadDigest","reopeningChallenge"]);
function deny(s){throw Error("DENY: "+s);}
const hash=x=>createHash("sha256").update(x).digest("hex");
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid recovery digest");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid recovery record");
 const out={};for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d))deny("invalid recovery record");out[k]=d.value;}return Object.freeze(out);
}
function encode(r){return Buffer.from(JSON.stringify([DOMAIN,"RECOVERY_LEDGER_REOPENING_CLAIM",...FIELDS.map(k=>hex(r[k]))]));}
function payload(record){return encode(snapshot(record,FIELDS));}
function pair(x){
 if(!Array.isArray(x)||Object.getOwnPropertyDescriptor(x,"length")?.value!==2)deny("two recovery witnesses required");
 return [0,1].map(i=>{const d=Object.getOwnPropertyDescriptor(x,String(i));if(!d||!d.enumerable||!("value" in d))deny("invalid recovery witness position");return snapshot(d.value,["publicKeyPem","fingerprint","signature"]);});
}
// Trusted host supplies current context and two independently retained key pins.
// A signed claim does not itself prove independent custody, freshness, or replay prevention.
function audit(expected,record,firstPin,secondPin,witnesses){
 const e=snapshot(expected,FIELDS),r=snapshot(record,FIELDS),bytes=encode(r);
 for(const k of FIELDS)if(hex(e[k])!==r[k])deny("recovery binding mismatch: "+k);
 const pins=new Set([hex(firstPin),hex(secondPin)]);if(pins.size!==2)deny("distinct recovery pins required");
 for(const w of pair(witnesses)){
  if(typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)deny("invalid recovery witness key");
  const key=createPublicKey(w.publicKeyPem);
  if(key.asymmetricKeyType!=="ed25519")deny("invalid recovery witness key type");
  const fp=hash(key.export({type:"spki",format:"der"}));
  if(fp!==hex(w.fingerprint)||!pins.delete(fp))deny("recovery witness pin mismatch");
  if(typeof w.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(w.signature))deny("invalid recovery signature");
  const sig=Buffer.from(w.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==w.signature||!verify(null,bytes,key,sig))deny("recovery signature mismatch");
 }
 return Object.freeze({verdict:"DUAL_SIGNED_RECOVERY_LEDGER_REOPENING_CLAIM_ONLY",claimDigest:hash(bytes),checkpointDigest:r.checkpointDigest,witnessSignaturesChecked:2,externalAuthorityIndependentlyAuthenticated:false,replayProtectionVerified:false,historyIndependentlyVerified:false,registryIdentityIndependentlyVerified:false,databaseRollbackProtectionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
// Explicit opt-in local recovery-ledger reopen after signed claim check. Path-to-registry identity
// mapping and current pins remain host prerequisites; no global permission is granted.
function recover(path,expected,record,firstPin,secondPin,witnesses){
 const evidence=audit(expected,record,firstPin,secondPin,witnesses);
 const registry=reopenAnchored(path,evidence.checkpointDigest);
 return Object.freeze({registry,evidence});
}
module.exports={DOMAIN,payload,audit,recover};
