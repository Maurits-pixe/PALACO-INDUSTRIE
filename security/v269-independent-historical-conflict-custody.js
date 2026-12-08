"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const attest=require("./v268-independent-historical-conflict-attestation");
const lease=require("./v250-runtime-lease-ledger");
const quarantine=require("./v267-historical-checkpoint-conflict-registry");
const DOMAIN="PALACO-INDUSTRIE/v269/historical-conflict-custody/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid custody record");}
function roster(p,bundles,witnesses,witnessPin,attestors,attestorPin,custodians){
 if(attest.roster(p,bundles,witnesses,witnessPin,attestors)!==attestorPin)deny("attestor anchor mismatch");
 const blocked=new Set([...p.forbidden,...p.runtimeForbidden]),ids=new Set();
 for(const x of [...p.runtimePins,...p.reviewers,...p.signers,...witnesses,...bundles.flatMap(b=>[...b.witnesses,...b.bundles.flatMap(z=>[...z.attestors,...z.custodians]),...b.attestors,...b.custodians]),...attestors]){
 ids.add(x.id);blocked.add(createHash("sha256").update(createPublicKey(x.publicKeyPem).export({type:"spki",format:"der"})).digest("hex"));}
 if(!Array.isArray(custodians)||custodians.length!==2||custodians.some(x=>ids.has(x.id)))deny("non-independent quarantine custodian");
 return hash([DOMAIN,"ROSTER",quarantine.policy(p,bundles,witnesses,witnessPin),attestorPin,lease.reviewerDigest(custodians,[...blocked])]);
}
function genesis(policy,attestorPin,custodianPin){return hash([DOMAIN,"GENESIS",hex(policy),hex(attestorPin),hex(custodianPin)]);}
function payload(r){
 exact(r,["sequence","previous","policy","attestorPin","custodianPin","checkpointDigest","incidentCount","incidentHead","artifactDigest","artifactBytes"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0||r.incidentCount>1000||!Number.isSafeInteger(r.artifactBytes)||r.artifactBytes<1||r.artifactBytes>128000000)deny("invalid receipt bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",r.sequence,hex(r.previous),hex(r.policy),hex(r.attestorPin),hex(r.custodianPin),hex(r.checkpointDigest),r.incidentCount,hex(r.incidentHead),hex(r.artifactDigest),r.artifactBytes]));
}
function receiptDigest(cp){return hash([DOMAIN,"SIGNED",payload(cp.record).toString("base64"),cp.signatures.map(s=>[s.custodianId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);}
function verifyCustody(p,bundles,witnesses,witnessPin,attestors,attestorPin,chain,checkpointTip,custodians,custodianPin,receipts,artifacts,receiptTip){
 const policy=quarantine.policy(p,bundles,witnesses,witnessPin);
 if(roster(p,bundles,witnesses,witnessPin,attestors,attestorPin,custodians)!==custodianPin)deny("custodian anchor mismatch");
 const records=attest.verifyChain(p,bundles,witnesses,witnessPin,attestors,attestorPin,chain,checkpointTip);
 hex(receiptTip);
 if(!Array.isArray(receipts)||!Array.isArray(artifacts)||receipts.length!==records.length||artifacts.length!==records.length)deny("incomplete custody coverage");
 const keys=new Map(custodians.map(x=>[x.id,createPublicKey(x.publicKeyPem)]));
 let previous=genesis(policy,attestorPin,custodianPin),total=0;
 for(let i=0;i<receipts.length;i++){
 const cp=receipts[i];exact(cp,["record","signatures"]);const r=cp.record,b=payload(r),a=artifacts[i];exact(a,["digest","bytes"]);
 if(r.sequence!==i+1||r.previous!==previous||r.policy!==policy||r.attestorPin!==attestorPin||r.custodianPin!==custodianPin||r.checkpointDigest!==attest.checkpointDigest(chain[i])||r.incidentCount!==records[i].incidentCount||r.incidentHead!==records[i].incidentHead||r.artifactDigest!==a.digest||r.artifactBytes!==a.bytes)deny("receipt binding mismatch");
 total+=r.artifactBytes;if(total>512000000)deny("cumulative artifact budget exceeded");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two custody signatures required");
 const seen=new Set();for(const s of cp.signatures){exact(s,["custodianId","signature"]);
 if(!keys.has(s.custodianId)||seen.has(s.custodianId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid custody signature");
 const sig=Buffer.from(s.signature,"base64");if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,b,keys.get(s.custodianId),sig))deny("custody signature mismatch");seen.add(s.custodianId);}
 previous=receiptDigest(cp);
 }
 if(previous!==receiptTip)deny("receipt terminal mismatch");
 return Object.freeze({verdict:"SIGNED_HISTORICAL_CONFLICT_CUSTODY_CLAIMS_ONLY",receiptsChecked:receipts.length,custodySignaturesChecked:receipts.length*2,artifactBytesClaimed:total,receiptHead:previous,actualExternalRetentionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,roster,genesis,payload,receiptDigest,verifyCustody};
