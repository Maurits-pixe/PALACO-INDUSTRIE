"use strict";

const {fingerprint}=require("./v186-signer-succession-guard");
const {verifyTimeChronology}=require("./v188-independent-time-witness");

const DOMAIN="PALACO-INDUSTRIE/v189/cross-observer-time-consistency/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,fields){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid observer evidence shape");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("observer evidence accessors forbidden");
  }
}
/**
 * Compare independently anchored v188 observer histories. This is a
 * consistency verifier, not UTC truth, an authority registry or consensus.
 *
 * Each witness must carry its own EXTERNALLY authenticated final time digest.
 * Observer identities/keys must be pinned in an independent roster.
 */
function verifyObserverQuorum(bundle,policy,register,root,successionTip,
  policyWitnessPem,policyWitnessTip,pinnedObservers,bounds,maximumSkewMs){
  exact(bundle,["domain","observers"]);
  if(bundle.domain!==DOMAIN)deny("observer bundle domain mismatch");
  if(!Array.isArray(bundle.observers)||bundle.observers.length<2||
    bundle.observers.length>32)deny("at least two observers required");
  if(!Array.isArray(pinnedObservers)||pinnedObservers.length!==bundle.observers.length) {
    deny("independently pinned observer roster required");
  }
  exact(bounds,["notBeforeMs","notAfterMs"]);
  if(!Number.isSafeInteger(maximumSkewMs)||maximumSkewMs<0||
    maximumSkewMs>86400000)deny("invalid externally accepted clock skew");
  const pins=new Map(),claimedKeys=new Set();
  for(const observer of pinnedObservers){
    exact(observer,["id","publicKeyPem","trustedTimeTip"]);
    if(typeof observer.id!=="string"||!ID.test(observer.id)||pins.has(observer.id)){
      deny("duplicate or invalid pinned observer");
    }
    const fp=fingerprint(observer.publicKeyPem);
    if(claimedKeys.has(fp)||fp===fingerprint(policyWitnessPem)){
      deny("nonindependent observer public keys");
    }
    claimedKeys.add(fp);
    if(typeof observer.trustedTimeTip!=="string"||
       !/^[0-9a-f]{64}$/.test(observer.trustedTimeTip))deny("unauthenticated observer tip");
    pins.set(observer.id,observer);
  }
  const seen=new Set(),verified=[];
  for(const item of bundle.observers){
    exact(item,["id","timeline"]);
    if(typeof item.id!=="string"||!pins.has(item.id)||seen.has(item.id)){
      deny("observer substitution or duplicate");
    }
    seen.add(item.id);
    const pin=pins.get(item.id);
    const status=verifyTimeChronology(item.timeline,policy,register,root,successionTip,
      policyWitnessPem,policyWitnessTip,pin.publicKeyPem,pin.trustedTimeTip,bounds);
    verified.push({id:item.id,timeDigest:status.timeDigest,stamps:item.timeline.stamps});
  }
  if(seen.size!==pins.size)deny("missing pinned observer");
  const count=verified[0].stamps.length;
  for(let epoch=0;epoch<count;epoch++){
    let minimum=Number.MAX_SAFE_INTEGER,maximum=0;
    const event=verified[0].stamps[epoch].eventDigest;
    for(const obs of verified){
      const stamp=obs.stamps[epoch];
      if(stamp.eventDigest!==event||stamp.successionDigest!==successionTip){
        deny("cross-observer publication equivocation");
      }
      minimum=Math.min(minimum,stamp.unixMs);
      maximum=Math.max(maximum,stamp.unixMs);
    }
    if(maximum-minimum>maximumSkewMs)deny("cross-observer time disagreement");
  }
  return Object.freeze({verdict:"MULTI_OBSERVER_CONSISTENCY_ONLY",
    observersChecked:verified.length,epochsChecked:count,
    observerIds:Object.freeze(verified.map(x=>x.id).sort()),
    maximumAcceptedSkewMs:maximumSkewMs});
}
/**
 * Detect split-view publications signed by ONE observer at the same epoch.
 * The two independently anchored chains must be verified before comparison.
 * Identical epoch and divergent signed content => evidence of equivocation.
 */
function detectObserverEquivocation(left,right,policy,register,root,successionTip,
  policyWitnessPem,policyWitnessTip,pinLeft,pinRight,bounds){
  for(const pin of [pinLeft,pinRight]){
    exact(pin,["id","publicKeyPem","trustedTimeTip"]);
  }
  if(pinLeft.id!==pinRight.id||fingerprint(pinLeft.publicKeyPem)!==
    fingerprint(pinRight.publicKeyPem))deny("split-view comparisons require same pinned observer");
  const first=verifyTimeChronology(left,policy,register,root,successionTip,
    policyWitnessPem,policyWitnessTip,pinLeft.publicKeyPem,pinLeft.trustedTimeTip,bounds);
  const second=verifyTimeChronology(right,policy,register,root,successionTip,
    policyWitnessPem,policyWitnessTip,pinRight.publicKeyPem,pinRight.trustedTimeTip,bounds);
  if(first.stampsChecked!==second.stampsChecked)deny("observer publication length mismatch");
  let divergentEpoch=null;
  for(let i=0;i<left.stamps.length;i++){
    const a=left.stamps[i],b=right.stamps[i];
    if(a.unixMs!==b.unixMs||a.signature!==b.signature||
       a.eventDigest!==b.eventDigest||a.successionDigest!==b.successionDigest||
       a.previousDigest!==b.previousDigest){
      divergentEpoch=i+1;break;
    }
  }
  return Object.freeze({
    verdict:divergentEpoch===null?"SAME_OBSERVER_VIEW_ONLY":"OBSERVER_EQUIVOCATION_DETECTED",
    divergentEpoch,observerId:pinLeft.id
  });
}
module.exports={DOMAIN,verifyObserverQuorum,detectObserverEquivocation};
