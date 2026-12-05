"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {fingerprint}=require("./v186-signer-succession-guard");
const {detectObserverEquivocation}=require("./v189-multi-observer-consistency");

const DOMAIN="PALACO-INDUSTRIE/v190/signed-equivocation-incident/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,fields){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
     (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
     Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid incident evidence schema");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("incident accessor forbidden");
  }
}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid independent public key");
  let k;try{k=createPublicKey(pem);}catch{deny("invalid independent public key");}
  if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
    k.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 public key required");
  return k;
}
function sig(s){
  if(typeof s!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s))deny("invalid signature encoding");
  const b=Buffer.from(s,"base64");
  if(b.length!==64||b.toString("base64")!==s)deny("noncanonical signature encoding");
  return b;
}
function sha(data){return createHash("sha256").update(data).digest("hex");}
function timelineDigest(timeline){
  exact(timeline,["domain","timeWitnessPublicKeyPem","stamps"]);
  if(!Array.isArray(timeline.stamps)||timeline.stamps.length<1||timeline.stamps.length>10000){
    deny("invalid recorded time history");
  }
  const stamps=timeline.stamps.map(s=>{
    exact(s,["epoch","unixMs","eventDigest","successionDigest","previousDigest","signature"]);
    if(!Number.isSafeInteger(s.epoch)||s.epoch<1||
      !Number.isSafeInteger(s.unixMs)||s.unixMs<0||
      ![s.eventDigest,s.successionDigest,s.previousDigest].every(v=>typeof v==="string"&&HEX.test(v))){
      deny("malformed time statement");
    }
    sig(s.signature);
    return [s.epoch,s.unixMs,s.eventDigest,s.successionDigest,s.previousDigest,s.signature];
  });
  return sha(Buffer.from(JSON.stringify([DOMAIN,"timeline",timeline.domain,
    timeline.timeWitnessPublicKeyPem,stamps]),"utf8"));
}
function incidentPayload(record){
  exact(record,["domain","observerId","divergentEpoch","leftTimeTip","rightTimeTip",
    "leftTimelineDigest","rightTimelineDigest"]);
  if(record.domain!==DOMAIN||typeof record.observerId!=="string"||!ID.test(record.observerId)||
    !Number.isSafeInteger(record.divergentEpoch)||record.divergentEpoch<1||
    ![record.leftTimeTip,record.rightTimeTip,record.leftTimelineDigest,
      record.rightTimelineDigest].every(v=>typeof v==="string"&&HEX.test(v))||
    record.leftTimeTip===record.rightTimeTip||
    record.leftTimelineDigest===record.rightTimelineDigest){
    deny("invalid conflicting incident");
  }
  return Buffer.from(JSON.stringify([DOMAIN,record.observerId,record.divergentEpoch,
    record.leftTimeTip,record.rightTimeTip,record.leftTimelineDigest,
    record.rightTimelineDigest]),"utf8");
}
function receiptPayload(incidentDigest,reviewerId){
  if(typeof incidentDigest!=="string"||!HEX.test(incidentDigest)||
    typeof reviewerId!=="string"||!ID.test(reviewerId))deny("invalid reviewer receipt");
  return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",incidentDigest,reviewerId]),"utf8");
}
/**
 * Third-party verifier: callers independently authenticate the observer
 * time tips and keys, investigator key and TWO reviewer keys.
 * Never grant release authority from an incident or signed receipt.
 */
function verifyIncidentHandoff(bundle,trust){
  exact(bundle,["record","leftTimeline","rightTimeline","investigatorSignature","receipts"]);
  exact(trust,["policy","register","root","successionTip","policyWitnessPem","policyWitnessTip",
    "leftPin","rightPin","bounds","investigatorPublicKeyPem","reviewers"]);
  const record=bundle.record;
  const detected=detectObserverEquivocation(bundle.leftTimeline,bundle.rightTimeline,
    trust.policy,trust.register,trust.root,trust.successionTip,trust.policyWitnessPem,
    trust.policyWitnessTip,trust.leftPin,trust.rightPin,trust.bounds);
  if(detected.verdict!=="OBSERVER_EQUIVOCATION_DETECTED")deny("no verified equivocation");
  const payload=incidentPayload(record);
  if(record.observerId!==detected.observerId||
    record.divergentEpoch!==detected.divergentEpoch||
    record.leftTimeTip!==trust.leftPin.trustedTimeTip||
    record.rightTimeTip!==trust.rightPin.trustedTimeTip||
    record.leftTimelineDigest!==timelineDigest(bundle.leftTimeline)||
    record.rightTimelineDigest!==timelineDigest(bundle.rightTimeline)){
    deny("incident does not bind verified publications");
  }
  const investigatorKey=key(trust.investigatorPublicKeyPem);
  if(!verify(null,payload,investigatorKey,sig(bundle.investigatorSignature))){
    deny("investigator signature mismatch");
  }
  if(!Array.isArray(trust.reviewers)||trust.reviewers.length!==2||
    !Array.isArray(bundle.receipts)||bundle.receipts.length!==2){
    deny("exactly two independently pinned reviewer receipts required");
  }
  const pins=new Map(),usedKeys=new Set([
    fingerprint(trust.investigatorPublicKeyPem),fingerprint(trust.leftPin.publicKeyPem),
    fingerprint(trust.policyWitnessPem)
  ]);
  for(const reviewer of trust.reviewers){
    exact(reviewer,["id","publicKeyPem"]);
    if(typeof reviewer.id!=="string"||!ID.test(reviewer.id)||pins.has(reviewer.id)){
      deny("duplicate reviewer identity");
    }
    const fp=fingerprint(reviewer.publicKeyPem);
    if(usedKeys.has(fp))deny("reviewers must have distinct independent public keys");
    usedKeys.add(fp);
    pins.set(reviewer.id,key(reviewer.publicKeyPem));
  }
  const digest=sha(payload),seen=new Set();
  for(const receipt of bundle.receipts){
    exact(receipt,["reviewerId","incidentDigest","signature"]);
    if(typeof receipt.reviewerId!=="string"||!pins.has(receipt.reviewerId)||
      seen.has(receipt.reviewerId))deny("untrusted or duplicate receipt reviewer");
    if(receipt.incidentDigest!==digest)deny("receipt incident digest mismatch");
    if(!verify(null,receiptPayload(digest,receipt.reviewerId),
      pins.get(receipt.reviewerId),sig(receipt.signature)))deny("reviewer signature mismatch");
    seen.add(receipt.reviewerId);
  }
  return Object.freeze({verdict:"SIGNED_EQUIVOCATION_HANDOFF_ONLY",
    incidentDigest:digest,observerId:record.observerId,
    divergentEpoch:record.divergentEpoch,receiptsChecked:seen.size});
}
module.exports={DOMAIN,timelineDigest,incidentPayload,receiptPayload,verifyIncidentHandoff};
