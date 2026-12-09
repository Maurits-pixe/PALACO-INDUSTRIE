"use strict";
const {createPublicKey,verify}=require("node:crypto");
const registry=require("./v302-durable-constitutional-recovery-archive-challenge-registry");
const challenge=require("./v301-constitutional-recovery-archive-challenge");
const custody=require("./v300-independent-constitutional-recovery-archive-custody");
const quarantine=require("./v298-constitutional-recovery-conflict-quarantine");
const DOMAIN="PALACO-INDUSTRIE/v303/constitutional-recovery-historical-response-evidence/1";
function deny(s){throw Error("DENY: "+s);}
function auditResponses(file,policy,head,count,bundles,historical){
 if(!Array.isArray(bundles)||bundles.length>1000)deny("invalid historical custody bundle count");
 const map=new Map();let receiptBudget=0;
 for(const b of structuredClone(bundles)){
 if(!b||Object.keys(b).sort().join(',')!=='artifacts,attestorPin,attestors,chain,checkpointTip,custodianPin,custodians,p,receiptTip,receipts')deny('invalid historical custody bundle envelope');
 const {p,attestors,attestorPin,chain,checkpointTip,custodians,custodianPin,receipts,artifacts,receiptTip}=b;
 if(quarantine.policy(p)!==policy||map.has(receiptTip))deny("invalid or duplicate custody bundle");
 if(!Array.isArray(receipts)||(receiptBudget+=receipts.length)>10000)deny("historical receipt budget exceeded");
 custody.verifyCustody(p,attestors,attestorPin,chain,checkpointTip,custodians,custodianPin,receipts,artifacts,receiptTip);
 map.set(receiptTip,{checkpointTip,custodianPin,artifacts,keys:new Map(custodians.map(k=>[k.id,createPublicKey(k.publicKeyPem)]))});
 }
 let checked=0,signatures=0,issued=0;const used=new Set();
 const a=registry.audit(file,policy,head,count,events=>{
 const sessions=new Map();
 for(const e of events){
 if(e.state==="ISSUED"){
 const c=JSON.parse(e.evidence),b=map.get(c.receiptTip);
 if(!b||c.checkpointTip!==b.checkpointTip||c.custodianPin!==b.custodianPin)deny("historical custody bundle missing or mismatched");
 const m=b.artifacts[c.artifactSequence-1];
 if(!m||m.digest!==c.artifactDigest||m.bytes!==c.artifactBytes)deny("historical artifact binding mismatch");
 sessions.set(e.nonce,{c,b});used.add(c.receiptTip);issued++;
 }else if(e.state==="VERIFIED"){
 const s=sessions.get(e.nonce),proof=JSON.parse(e.evidence);
 if(!s||!Array.isArray(proof)||proof.length!==2)deny("historical response evidence missing");
 const seen=new Set();
 for(const r of proof){
 if(!r||Object.keys(r).sort().join(",")!=="custodianId,signature"||!s.b.keys.has(r.custodianId)||seen.has(r.custodianId)||typeof r.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature))deny("invalid historical response signer");
 const sig=Buffer.from(r.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==r.signature||!verify(null,challenge.responsePayload(s.c,r.custodianId),s.b.keys.get(r.custodianId),sig))deny("historical response signature mismatch");
 seen.add(r.custodianId);signatures++;
 }
 checked++;
 }
 }
 if(historical!==undefined){if(typeof historical!=="function")deny("invalid historical audit");historical(Object.freeze([registry.genesis(policy),...events.map(e=>e.digest)]));}
 });
 if(used.size!==map.size||checked!==a.counts.VERIFIED||issued!==a.total)deny("historical response coverage mismatch");
 return Object.freeze({...a,historicalResponsesReverified:true,historicalResponseSignaturesChecked:signatures,historicalVerifiedChallengesChecked:checked,historicalCustodyBundlesChecked:used.size,historicalArtifactBytesReverified:false,independentCustodianPossessionVerified:false,historicalDeadlineIndependentlyVerified:false,historicalAuthenticatedTransportVerified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,auditResponses};
