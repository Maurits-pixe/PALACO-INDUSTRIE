"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const quarantine=require("./v298-constitutional-recovery-conflict-quarantine");
const lease=require("./v295-constitutional-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v299/constitutional-recovery-quarantine-attestation/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function roster(p,pins){
 const policy=quarantine.policy(p),blocked=new Set([...p.forbidden,...p.runtimeForbidden]),ids=new Set();
 for(const x of [...p.runtimePins,...p.reviewers,...p.signers]){
 ids.add(x.id);blocked.add(createHash("sha256").update(createPublicKey(x.publicKeyPem).export({type:"spki",format:"der"})).digest("hex"));
 }
 if(!Array.isArray(pins)||pins.length!==2||pins.some(x=>ids.has(x.id)))deny("non-independent quarantine attestor");
 return hash([DOMAIN,"ROSTER",policy,lease.reviewerDigest(pins,[...blocked])]);
}
function genesis(policy,pin){return hash([DOMAIN,"GENESIS",hex(policy),hex(pin)]);}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!('value' in d)||!d.enumerable;}))deny('invalid checkpoint record');}
function payload(r){
 exact(r,['attestorPin','incidentCount','incidentHead','policy','previous','sequence']);
 if(!r||Object.keys(r).sort().join(",")!=="attestorPin,incidentCount,incidentHead,policy,previous,sequence"||!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0||r.incidentCount>1000)deny("invalid quarantine checkpoint");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",r.sequence,hex(r.previous),hex(r.policy),hex(r.attestorPin),r.incidentCount,hex(r.incidentHead)]));
}
function checkpointDigest(cp){return hash([DOMAIN,"SIGNED",payload(cp.record).toString("base64"),cp.signatures.map(s=>[s.attestorId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);}
function verifyChain(p,pins,pin,chain,terminal){
 const policy=quarantine.policy(p);
 if(roster(p,pins)!==pin)deny("attestor anchor mismatch");
 hex(terminal);
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000)deny("invalid checkpoint chain");
 const keys=new Map(pins.map(x=>[x.id,createPublicKey(x.publicKeyPem)]));
 let previous=genesis(policy,pin),old=null;const records=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];exact(cp,['record','signatures']);const r=cp.record,b=payload(r);
 if(r.sequence!==i+1||r.previous!==previous||r.policy!==policy||r.attestorPin!==pin||(r.incidentCount===0&&r.incidentHead!==quarantine.genesis(policy)))deny("checkpoint continuity mismatch");
 if(old&&(r.incidentCount<old.incidentCount||(r.incidentCount===old.incidentCount&&r.incidentHead!==old.incidentHead)))deny("checkpoint rollback or conflict");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two attestor signatures required");
 const seen=new Set();for(const s of cp.signatures){exact(s,['attestorId','signature']);
 if(!keys.has(s.attestorId)||seen.has(s.attestorId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid attestor signature");
 const sig=Buffer.from(s.signature,"base64");if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,b,keys.get(s.attestorId),sig))deny("attestor signature mismatch");seen.add(s.attestorId);}
 previous=checkpointDigest(cp);old=r;records.push(r);
 }
 if(previous!==terminal)deny("checkpoint terminal mismatch");return records;
}
function auditAttested(file,p,policy,head,count,pins,pin,chain,terminal){
 const q=structuredClone(p),ps=structuredClone(pins),cs=structuredClone(chain);
 if(quarantine.policy(q)!==policy)deny("policy anchor mismatch");
 const records=verifyChain(q,ps,pin,cs,terminal),last=records[records.length-1];
 if(last.incidentCount!==count||last.incidentHead!==head)deny("terminal quarantine binding mismatch");
 let complete=false;
 const a=quarantine.audit(file,q,policy,head,count,prefixes=>{
 for(const r of records)if(prefixes[r.incidentCount]!==r.incidentHead)deny("historical quarantine prefix mismatch");
 complete=true;
 });
 if(!complete)deny("historical audit incomplete");
 return Object.freeze({...a,checkpointsChecked:records.length,attestorSignaturesChecked:records.length*2,historicalPrefixesReverified:true,independentAttestorOrganizationsVerified:false,externalCustodyVerified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,roster,genesis,payload,checkpointDigest,verifyChain,auditAttested};
