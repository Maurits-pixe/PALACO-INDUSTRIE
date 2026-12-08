"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {auditCrossRegistry}=require("./v230-cross-registry-recovery-audit");
const DOMAIN="PALACO-INDUSTRIE/v231/signed-recovery-plan/1";
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(s){throw new Error("DENY: "+s);}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function recoveryPayload(r){
 exact(r,["domain","archiveId","challengeDigest","incidentHead","incidentCount","nonce","binding","action"]);
 if(r.domain!==DOMAIN||r.action!=="PROPOSE_REJECTED_INCIDENT_RECONCILIATION"||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0||r.incidentCount>=10000)deny("unsupported recovery action or count");
 return Buffer.from(JSON.stringify([DOMAIN,id(r.archiveId),digest(r.challengeDigest),digest(r.incidentHead),r.incidentCount,digest(r.nonce),digest(r.binding),r.action]));
}
function trust(pins,forbidden){
 if(!Array.isArray(pins)||pins.length!==2||!Array.isArray(forbidden))deny("independent reviewer pins required");
 const keys=new Map(),fps=new Set(forbidden.map(digest));
 for(const p of pins){
 exact(p,["id","publicKeyPem"]);id(p.id);
 if(keys.has(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid reviewer pin");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid reviewer key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical reviewer key");
 const fp=hash(k.export({type:"spki",format:"der"}));if(fps.has(fp))deny("reused or forbidden reviewer key");fps.add(fp);keys.set(p.id,k);
 }
 return keys;
}
// Independently authenticated pins, forbidden fingerprints and frozen snapshot
// anchors are mandatory. No plan is executed or marked as consumed here.
function verifyRecoveryPlan(challengeFile,incidentFile,archiveId,externalHead,externalCount,externalChallengeDigest,plan,pins,forbidden){
 exact(plan,["record","signatures"]);const r=plan.record,payload=recoveryPayload(r);
 if(r.archiveId!==archiveId||r.challengeDigest!==externalChallengeDigest||r.incidentHead!==externalHead||r.incidentCount!==externalCount)deny("recovery snapshot binding mismatch");
 const keys=trust(pins,forbidden),seen=new Set();
 if(!Array.isArray(plan.signatures)||plan.signatures.length!==2)deny("two recovery signatures required");
 for(const s of plan.signatures){
 exact(s,["reviewerId","signature"]);const k=keys.get(s.reviewerId);
 if(!k||seen.has(s.reviewerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid recovery signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,k,b))deny("recovery signature mismatch");
 seen.add(s.reviewerId);
 }
 const audit=auditCrossRegistry(challengeFile,incidentFile,archiveId,externalHead,externalCount,externalChallengeDigest);
 if(!audit.unresolved.some(x=>x.nonce===r.nonce&&x.binding===r.binding&&x.reason==="REJECTED_WITHOUT_INCIDENT"))deny("eligible rejected challenge not established");
 return Object.freeze({verdict:"SIGNED_RECOVERY_PROPOSAL_VERIFIED_ONLY",proposalId:hash(payload),reviewersChecked:seen.size,authorization:"DENY",releaseAllowed:false,executionAllowed:false});
}
module.exports={DOMAIN,recoveryPayload,verifyRecoveryPlan};
