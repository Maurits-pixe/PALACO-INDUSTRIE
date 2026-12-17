"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const registry=require("./v271-durable-historical-conflict-challenge-registry");
const evidence=require("./v272-historical-conflict-challenge-response-evidence");
const custody=require("./v269-independent-historical-conflict-custody");
const quarantine=require("./v267-historical-checkpoint-conflict-registry");
const lease=require("./v250-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v273/historical-conflict-challenge-ledger-attestation/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid checkpoint record");}
function roster(p,bundles,pins){
 if(!Array.isArray(bundles)||bundles.length<1||bundles.length>1000)deny("invalid custody bundles");
 const policy=quarantine.policy(p,bundles[0].bundles,bundles[0].witnesses,bundles[0].witnessPin),blocked=new Set([...p.forbidden,...p.runtimeForbidden]),ids=new Set();
 if(!Array.isArray(bundles)||bundles.length>1000)deny("invalid custody bundles");
 function block(x){ids.add(x.id);blocked.add(createHash("sha256").update(createPublicKey(x.publicKeyPem).export({type:"spki",format:"der"})).digest("hex"));}
 for(const x of [...p.runtimePins,...p.reviewers,...p.signers])block(x);
 for(const b of bundles){
 if(quarantine.policy(b.p,b.bundles,b.witnesses,b.witnessPin)!==policy||custody.roster(b.p,b.bundles,b.witnesses,b.witnessPin,b.attestors,b.attestorPin,b.custodians)!==b.custodianPin)deny("historical custody policy mismatch");
 for(const x of [...b.witnesses,...b.bundles.flatMap(z=>[...z.witnesses,...z.bundles.flatMap(y=>[...y.attestors,...y.custodians]),...z.attestors,...z.custodians]),...b.attestors,...b.custodians])block(x);
 }
 if(!Array.isArray(pins)||pins.length!==2||pins.some(x=>ids.has(x.id)))deny("non-independent ledger witness");
 return hash([DOMAIN,"ROSTER",policy,lease.reviewerDigest(pins,[...blocked])]);
}
function genesis(policy,pin){return hash([DOMAIN,"GENESIS",hex(policy),hex(pin)]);}
function payload(r){
 exact(r,["sequence","previous","policy","witnessPin","eventCount","eventHead"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.eventCount)||r.eventCount<0||r.eventCount>30000)deny("invalid checkpoint bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",r.sequence,hex(r.previous),hex(r.policy),hex(r.witnessPin),r.eventCount,hex(r.eventHead)]));
}
function checkpointDigest(cp){return hash([DOMAIN,"SIGNED",payload(cp.record).toString("base64"),cp.signatures.map(s=>[s.witnessId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);}
function verifyChain(policy,pin,pins,chain,terminal){
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000)deny("invalid checkpoint chain");
 hex(terminal);
 const keys=new Map(pins.map(x=>[x.id,createPublicKey(x.publicKeyPem)]));
 let previous=genesis(policy,pin),old=null;const records=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];exact(cp,["record","signatures"]);const r=cp.record,b=payload(r);
 if(r.sequence!==i+1||r.previous!==previous||r.policy!==policy||r.witnessPin!==pin||(r.eventCount===0&&r.eventHead!==registry.genesis(policy)))deny("checkpoint continuity mismatch");
 if(old&&(r.eventCount<old.eventCount||(r.eventCount===old.eventCount&&r.eventHead!==old.eventHead)))deny("checkpoint rollback or conflict");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two witness signatures required");
 const seen=new Set();for(const s of cp.signatures){exact(s,["witnessId","signature"]);
 if(!keys.has(s.witnessId)||seen.has(s.witnessId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid witness signature");
 const sig=Buffer.from(s.signature,"base64");if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,b,keys.get(s.witnessId),sig))deny("witness signature mismatch");seen.add(s.witnessId);}
 previous=checkpointDigest(cp);old=r;records.push(r);
 }
 if(previous!==terminal)deny("checkpoint terminal mismatch");return records;
}
function auditAttested(file,p,policy,head,count,bundles,pins,pin,chain,terminal){
 const q=structuredClone(p),bs=structuredClone(bundles),ps=structuredClone(pins),cs=structuredClone(chain);
 if(quarantine.policy(q,bs[0]?.bundles,bs[0]?.witnesses,bs[0]?.witnessPin)!==policy||roster(q,bs,ps)!==pin)deny("ledger witness anchor mismatch");
 const records=verifyChain(policy,pin,ps,cs,terminal),last=records[records.length-1];
 if(last.eventHead!==head||last.eventCount!==count)deny("terminal ledger binding mismatch");
 let complete=false;
 const a=evidence.auditResponses(file,policy,head,count,bs,prefixes=>{
 for(const r of records)if(prefixes[r.eventCount]!==r.eventHead)deny("historical ledger prefix mismatch");complete=true;});
 if(!complete)deny("historical audit incomplete");
 return Object.freeze({...a,checkpointsChecked:records.length,witnessSignaturesChecked:records.length*2,historicalPrefixesReverified:true,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function compare(p,bundles,pins,pin,left,right,leftTip,rightTip){
 const policy=quarantine.policy(p,bundles[0]?.bundles,bundles[0]?.witnesses,bundles[0]?.witnessPin);
 if(roster(p,bundles,pins)!==pin)deny("ledger witness anchor mismatch");
 verifyChain(policy,pin,pins,left,leftTip);verifyChain(policy,pin,pins,right,rightTip);
 for(let i=0;i<Math.min(left.length,right.length);i++){
 const a=payload(left[i].record).toString("base64"),b=payload(right[i].record).toString("base64");
 if(a!==b)return Object.freeze({verdict:"CHALLENGE_LEDGER_SPLIT_VIEW",sequence:i+1,incidentId:hash([DOMAIN,"CONFLICT",policy,pin,i+1,[hash(a),hash(b)].sort()]),authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }
 return Object.freeze({verdict:"PREFIX_COMPATIBLE_ONLY",sequence:null,incidentId:null,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,roster,genesis,payload,checkpointDigest,auditAttested,compare};
