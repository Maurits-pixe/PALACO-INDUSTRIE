"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-execution-attestation/1";
const FIELDS=Object.freeze(["parserDigest","configurationDigest","manifestDigest","adapterEvidenceDigest","convergenceDigest","environmentDigest","challenge"]);
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid execution attestation digest");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid execution attestation record");
 const out={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d)||typeof d.value!=="string")deny("invalid execution attestation record");out[k]=d.value;}
 return Object.freeze(out);
}
function encode(r){return Buffer.from(JSON.stringify([DOMAIN,"EXECUTION_CLAIM",...FIELDS.map(k=>hex(r[k]))]));}
function payload(record){return encode(snapshot(record,FIELDS));}
// The expected record and key fingerprint must come from an independently trusted host.
// This is a read-only signed claim check, not an execution environment or replay store.
function audit(expected,record,publicKeyPem,expectedKeyFingerprint,signature){
 const e=snapshot(expected,FIELDS),r=snapshot(record,FIELDS),b=encode(r);
 for(const k of FIELDS)if(hex(e[k])!==r[k])deny("execution attestation binding mismatch: "+k);
 if(typeof publicKeyPem!=="string"||publicKeyPem.length>4096)deny("invalid execution witness key");
 const key=createPublicKey(publicKeyPem);
 if(key.asymmetricKeyType!=="ed25519")deny("invalid execution witness key type");
 const fingerprint=hash(key.export({type:"spki",format:"der"}));
 if(fingerprint!==hex(expectedKeyFingerprint))deny("execution witness anchor mismatch");
 if(typeof signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(signature))deny("invalid execution witness signature");
 const sig=Buffer.from(signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==signature||!verify(null,b,key,sig))deny("execution witness signature mismatch");
 return Object.freeze({verdict:"SIGNED_EXECUTION_ATTESTATION_CLAIM_ONLY",attestationDigest:hash(b),executionWitnessFingerprint:fingerprint,executionWitnessSignaturesChecked:1,challengeBindingVerified:true,challengeFreshnessVerified:false,replayProtectionVerified:false,parserExecutionIndependentlyVerified:false,environmentIndependentlyVerified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,payload,audit};
