"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {fingerprint}=require("./v186-signer-succession-guard");
const {verifyEpochPolicy,eventPayload,genesisDigest}=require("./v187-revocation-epoch-policy");

const DOMAIN="PALACO-INDUSTRIE/v188/independent-time-witness/1";
const HEX=/^[0-9a-f]{64}$/;
function deny(msg){throw new Error("DENY: "+msg);}
function exact(x,fields){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid time evidence shape");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("time evidence accessors forbidden");
  }
}
function hash(items){return createHash("sha256").update(JSON.stringify(items)).digest("hex");}
function validDigest(x,label){if(typeof x!=="string"||!HEX.test(x))deny("invalid "+label);}
function validTime(x,label){
  if(!Number.isSafeInteger(x)||x<0)deny("invalid "+label);
}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid time witness public key");
  let obj;
  try{obj=createPublicKey(pem);}catch{deny("invalid time witness public key");}
  if(obj.type!=="public"||obj.asymmetricKeyType!=="ed25519")deny("Ed25519 time witness required");
  if(obj.export({type:"spki",format:"pem"}).toString()!==pem)deny("noncanonical time witness key");
  return obj;
}
function sig(s){
  if(typeof s!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s))deny("invalid time signature");
  const b=Buffer.from(s,"base64");
  if(b.length!==64||b.toString("base64")!==s)deny("invalid time signature");
  return b;
}
function timePayload(epoch,unixMs,eventDigest,successionDigest,previousDigest){
  if(!Number.isSafeInteger(epoch)||epoch<1)deny("invalid time epoch");
  validTime(unixMs,"time");
  validDigest(eventDigest,"event digest");
  validDigest(successionDigest,"succession digest");
  validDigest(previousDigest,"previous time digest");
  return Buffer.from(JSON.stringify([DOMAIN,epoch,unixMs,eventDigest,successionDigest,previousDigest]),"utf8");
}
function timeGenesis(initialEventDigest,successionDigest,timeKeyFingerprint){
  validDigest(initialEventDigest,"initial event digest");
  validDigest(successionDigest,"succession digest");
  validDigest(timeKeyFingerprint,"time key fingerprint");
  return hash([DOMAIN,"GENESIS",initialEventDigest,successionDigest,timeKeyFingerprint]);
}
function eventTips(policy,root,witnessPem){
  const tips=[];
  let tip=genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witnessPem));
  for(const e of policy.events){
    const payload=eventPayload(e.epoch,e.kind,e.signerId,e.historyDigest,e.previousDigest);
    tip=hash(["PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1",
      "EVENT",tip,payload.toString("base64"),e.signature]);
    tips.push(tip);
  }
  return {initial:genesisDigest(root.initialFingerprint,root.initialId,fingerprint(witnessPem)),tips};
}
/**
 * An independently pinned Ed25519 witness attests claimed Unix milliseconds
 * to *each* fully verified v187 epoch. Time assertions are not independently
 * trusted UTC without out-of-band authority clock assurances.
 */
function verifyTimeChronology(timeline,policy,register,root,successionTip,
  witnessPem,witnessTip,timePem,trustedTimeTip,bounds){
  exact(timeline,["domain","timeWitnessPublicKeyPem","stamps"]);
  exact(bounds,["notBeforeMs","notAfterMs"]);
  validTime(bounds.notBeforeMs,"lower trusted time bound");
  validTime(bounds.notAfterMs,"upper trusted time bound");
  if(bounds.notAfterMs<bounds.notBeforeMs)deny("inverted trusted time bounds");
  if(timeline.domain!==DOMAIN)deny("time witness domain mismatch");
  const policyResult=verifyEpochPolicy(policy,register,root,successionTip,witnessPem,witnessTip);
  const witnessKey=key(timePem);
  if(timeline.timeWitnessPublicKeyPem!==timePem)deny("time witness substitution");
  if(fingerprint(timePem)===fingerprint(witnessPem))deny("time and policy witnesses must be independent");
  validDigest(trustedTimeTip,"externally trusted time tip");
  if(!Array.isArray(timeline.stamps)||timeline.stamps.length!==policy.events.length||
      timeline.stamps.length>10000)deny("missing or surplus time attestations");
  const events=eventTips(policy,root,witnessPem);
  let previous=timeGenesis(events.initial,successionTip,fingerprint(timePem));
  let lastTime=-1;
  for(let i=0;i<timeline.stamps.length;i++){
    const stamp=timeline.stamps[i];
    exact(stamp,["epoch","unixMs","eventDigest","successionDigest","previousDigest","signature"]);
    if(stamp.epoch!==i+1||stamp.previousDigest!==previous)deny("time sequence rollback or fork");
    if(stamp.eventDigest!==events.tips[i]||stamp.successionDigest!==successionTip){
      deny("cross-register chronology mismatch");
    }
    if(!Number.isSafeInteger(stamp.unixMs)||stamp.unixMs<=lastTime||
        stamp.unixMs<bounds.notBeforeMs||stamp.unixMs>bounds.notAfterMs)deny("untrusted or nonmonotonic time");
    const payload=timePayload(stamp.epoch,stamp.unixMs,stamp.eventDigest,
      stamp.successionDigest,stamp.previousDigest);
    if(!verify(null,payload,witnessKey,sig(stamp.signature)))deny("time witness signature mismatch");
    previous=hash([DOMAIN,"STAMP",previous,payload.toString("base64"),stamp.signature]);
    lastTime=stamp.unixMs;
  }
  if(previous!==trustedTimeTip)deny("time register rollback or end anchor mismatch");
  return Object.freeze({verdict:"CROSS_REGISTER_TIME_EVIDENCE_ONLY",
    stampsChecked:timeline.stamps.length,lastClaimedUnixMs:lastTime,
    timeDigest:previous,witnessDigest:policyResult.witnessDigest,
    successionDigest:policyResult.successionDigest});
}
module.exports={DOMAIN,timePayload,timeGenesis,verifyTimeChronology};
