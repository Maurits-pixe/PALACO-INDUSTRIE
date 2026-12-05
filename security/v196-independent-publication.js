"use strict";
// PALACO INDUSTRIE v196 — independently attested publication observations.
// Comparison exposes split views. No trusted live network or execution authority.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyPolicyHistory}=require("./v195-trust-policy-continuity");
const DOMAIN="PALACO-INDUSTRIE/v196/policy-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function object(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function number(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function payload(report){
 if(!object(report)||report.domain!==DOMAIN)deny("invalid publication domain");
 return Buffer.from(JSON.stringify([DOMAIN,"OBSERVATION",id(report.registryId),
   number(report.epoch),digest(report.policyHead),id(report.publicationId)]),"utf8");
}
function readWitnesses(trust){
 if(!object(trust)||!Array.isArray(trust.witnesses)||
    trust.witnesses.length<2||trust.witnesses.length>32||
    !object(trust.floor)||!object(trust.floor.latest))deny("invalid independent witness policy");
 id(trust.registryId);
 number(trust.floor.latest.epoch);digest(trust.floor.latest.digest);
 const keys=new Map(),fingerprints=new Set();
 for(const w of trust.witnesses){
   if(!object(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
     deny("invalid witness key");
   const witnessId=id(w.id);
   if(keys.has(witnessId))deny("duplicate witness identity");
   let publicKey;
   try{publicKey=createPublicKey(w.publicKeyPem);}catch{deny("malformed witness public key");}
   if(publicKey.asymmetricKeyType!=="ed25519")deny("wrong witness algorithm");
   const fp=createHash("sha256").update(publicKey.export({format:"der",type:"spki"})).digest("hex");
   if(fingerprints.has(fp))deny("reused witness public key");
   fingerprints.add(fp);keys.set(witnessId,publicKey);
 }
 return keys;
}
function verifyReport(report,trust){
 const bytes=payload(report),keys=readWitnesses(trust);
 if(report.registryId!==trust.registryId)deny("report registry mismatch");
 if(report.epoch<trust.floor.latest.epoch||
    report.epoch===trust.floor.latest.epoch&&report.policyHead!==trust.floor.latest.digest)
   deny("externally pinned publication rollback or fork");
 if(!Array.isArray(report.receipts)||report.receipts.length<2||
    report.receipts.length>keys.size)deny("independent publication receipts required");
 const seen=new Set();
 for(const receipt of report.receipts){
   if(!object(receipt))deny("invalid publication receipt");
   const witness=id(receipt.witnessId);
   if(seen.has(witness))deny("duplicate witness receipt");
   seen.add(witness);
   const key=keys.get(witness);
   if(!key)deny("unknown publication witness");
   if(typeof receipt.signature!=="string"||
      !/^[A-Za-z0-9+/]{86}==$/.test(receipt.signature))
     deny("invalid receipt signature encoding");
   const signature=Buffer.from(receipt.signature,"base64");
   if(signature.length!==64||signature.toString("base64")!==receipt.signature)
     deny("noncanonical publication receipt");
   if(!verify(null,bytes,key,signature))deny("invalid publication witness signature");
 }
 return Object.freeze({verdict:"SIGNED_PUBLICATION_OBSERVATION_ONLY",
   registryId:report.registryId,epoch:report.epoch,digest:report.policyHead,
   publicationId:report.publicationId,witnesses:seen.size,authorization:"DENY"});
}
function comparePublishedViews(left,right,trust){
 const a=verifyReport(left,trust),b=verifyReport(right,trust);
 if(a.registryId!==b.registryId)deny("cross-registry views");
 if(a.epoch===b.epoch&&a.digest!==b.digest)
   deny("SIGNED_SPLIT_VIEW_SAME_EPOCH");
 if(a.epoch!==b.epoch)
   return Object.freeze({verdict:"DIFFERENT_EPOCHS_NO_FRESHNESS_CLAIM",
     lowerEpoch:Math.min(a.epoch,b.epoch),higherEpoch:Math.max(a.epoch,b.epoch),
     authorization:"DENY"});
 return Object.freeze({verdict:"CONSISTENT_SIGNED_PUBLICATION_OBSERVATIONS_ONLY",
   epoch:a.epoch,digest:a.digest,authorization:"DENY"});
}
function auditPublishedPolicy(report,trust,history,historyPin){
 const published=verifyReport(report,trust);
 const verified=verifyPolicyHistory(history,historyPin);
 if(published.registryId!==verified.trust.registryId||
    published.epoch!==verified.epoch||published.digest!==verified.digest)
   deny("published anchor diverges from independently pinned policy history");
 return Object.freeze({verdict:"PUBLICATION_HISTORY_AUDIT_ONLY",
   epoch:published.epoch,digest:published.digest,witnesses:published.witnesses,
   authorization:"DENY"});
}
module.exports={DOMAIN,payload,verifyReport,comparePublishedViews,auditPublishedPolicy};
