"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const attest=require("./v237-independent-quarantine-checkpoint-attestation");
const DOMAIN="PALACO-INDUSTRIE/v238/quarantine-custody/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function key(p){
 exact(p,["id","publicKeyPem"]);id(p.id);
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid custody key");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid custody key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical custody key");
 return {k,fp:hash(k.export({type:"spki",format:"der"}))};
}
function policy(archiveId,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin){
 if(attest.attestorRosterDigest(archiveId,attestors,witnesses,epochs,forbidden,initialPin,witnessPin)!==attestorPin)deny("attestor anchor mismatch");
 if(!Array.isArray(custodians)||custodians.length!==2)deny("two custodians required");
 const blocked=new Set(forbidden),ids=new Set(),keys=new Map(),rows=[];
 for(const p of [...attestors,...witnesses,...epochs.flatMap(e=>e.pins)]){blocked.add(key(p).fp);ids.add(p.id);}
 for(const p of custodians){const {k,fp}=key(p);if(blocked.has(fp)||ids.has(p.id)||keys.has(p.id))deny("non-independent custodian");blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return {keys,anchor:hash(JSON.stringify([DOMAIN,"CUSTODIANS",id(archiveId),digest(attestorPin),rows]))};
}
function custodianRosterDigest(...args){return policy(...args).anchor;}
function genesis(archiveId,attestorPin,custodianPin){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId),digest(attestorPin),digest(custodianPin)]));}
function receiptPayload(r){
 exact(r,["archiveId","sequence","previous","checkpointDigest","incidentCount","incidentHead","artifactDigest","artifactBytes","custodianRosterDigest"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0||r.incidentCount>1000||!Number.isSafeInteger(r.artifactBytes)||r.artifactBytes<1||r.artifactBytes>128000000)deny("invalid receipt bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",id(r.archiveId),r.sequence,digest(r.previous),digest(r.checkpointDigest),r.incidentCount,digest(r.incidentHead),digest(r.artifactDigest),r.artifactBytes,digest(r.custodianRosterDigest)]));
}
function receiptDigest(r){return hash(JSON.stringify([DOMAIN,"SIGNED_RECEIPT",receiptPayload(r.record).toString("base64"),r.signatures.map(s=>[s.custodianId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]));}
// Expected artifacts and terminal anchors are trusted external inputs.
// Signed claims do not establish actual retention or retrievability.
function verifyCustody(archiveId,chain,receipts,artifacts,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,checkpointTip,custodianPin,receiptTip){
 const p=policy(archiveId,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin);
 if(p.anchor!==custodianPin)deny("custodian anchor mismatch");
 const a=attest.verifyChain(archiveId,chain,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,checkpointTip);
 digest(receiptTip);
 if(!Array.isArray(receipts)||!Array.isArray(artifacts)||receipts.length!==chain.length||artifacts.length!==chain.length)deny("incomplete custody coverage");
 let previous=genesis(archiveId,attestorPin,custodianPin);
 for(let i=0;i<receipts.length;i++){
 const receipt=receipts[i];exact(receipt,["record","signatures"]);const r=receipt.record,payload=receiptPayload(r),cp=chain[i].record,artifact=artifacts[i];
 exact(artifact,["digest","bytes"]);
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previous!==previous||r.checkpointDigest!==attest.checkpointDigest(chain[i])||r.incidentCount!==cp.incidentCount||r.incidentHead!==cp.incidentHead||r.custodianRosterDigest!==custodianPin||r.artifactDigest!==artifact.digest||r.artifactBytes!==artifact.bytes)deny("receipt binding mismatch");
 if(!Array.isArray(receipt.signatures)||receipt.signatures.length!==2)deny("two custody signatures required");
 const seen=new Set();
 for(const s of receipt.signatures){exact(s,["custodianId","signature"]);
 if(!p.keys.has(s.custodianId)||seen.has(s.custodianId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid custody signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,p.keys.get(s.custodianId),b))deny("custody signature mismatch");
 seen.add(s.custodianId);}
 previous=receiptDigest(receipt);
 }
 if(previous!==receiptTip)deny("receipt tip mismatch");
 return Object.freeze({verdict:"SIGNED_QUARANTINE_CUSTODY_CLAIMS_VERIFIED_ONLY",receiptsChecked:receipts.length,checkpointCount:a.checkpointsChecked,custodySignaturesChecked:receipts.length*2,receiptHead:previous,actualExternalRetentionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,custodianRosterDigest,genesis,receiptPayload,receiptDigest,verifyCustody};
