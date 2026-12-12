"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {genesis,DurableSplitViewIncidentRegister}=require("./v217-durable-split-view-incident-register");
const DOMAIN="PALACO-INDUSTRIE/v218/incident-checkpoint-attestation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(b){return createHash("sha256").update(b).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function checkpointGenesis(archiveId){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId)]));}
function checkpointPayload(r){
 exact(r,["domain","archiveId","sequence","incidentCount","incidentHead","previousCheckpoint"]);
 if(r.domain!==DOMAIN||!Number.isSafeInteger(r.sequence)||r.sequence<1||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0)deny("invalid checkpoint counters");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",id(r.archiveId),r.sequence,r.incidentCount,digest(r.incidentHead),digest(r.previousCheckpoint)]));
}
function signature(s){
 exact(s,["witnessId","signature"]);id(s.witnessId);
 if(typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid signature encoding");
 const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature)deny("noncanonical signature");return b;
}
function checkpointDigest(cp){
 exact(cp,["record","signatures"]);const payload=checkpointPayload(cp.record);
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two signatures required");
 const pairs=cp.signatures.map(s=>[id(s.witnessId),signature(s).toString("base64")]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 if(pairs[0][0]===pairs[1][0])deny("duplicate signer");
 return hash(JSON.stringify([DOMAIN,"SIGNED",payload.toString("base64"),pairs]));
}
function trust(pins,forbidden){
 if(!Array.isArray(pins)||pins.length!==2||!Array.isArray(forbidden))deny("independent witness pins required");
 const keys=new Map(),fps=new Set(forbidden.map(digest));
 for(const p of pins){exact(p,["id","publicKeyPem"]);id(p.id);
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000||keys.has(p.id))deny("invalid witness");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical Ed25519 key");
 const fp=hash(k.export({type:"spki",format:"der"}));if(fps.has(fp))deny("reused or forbidden key");fps.add(fp);keys.set(p.id,k);
 }return keys;
}
function verifyCheckpointChain(checkpoints,archiveId,pins,externalTip,externalHead,externalCount,forbidden){
 digest(externalTip);digest(externalHead);if(!Number.isSafeInteger(externalCount)||externalCount<0)deny("invalid external count");
 const keys=trust(pins,forbidden);
 if(!Array.isArray(checkpoints)||!checkpoints.length||checkpoints.length>10000)deny("invalid checkpoint history");
 let prior=checkpointGenesis(archiveId),count=-1,lastHead=null;
 for(let i=0;i<checkpoints.length;i++){
 const cp=checkpoints[i],next=checkpointDigest(cp),r=cp.record;
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previousCheckpoint!==prior||r.incidentCount<=count)deny("checkpoint rollback, replay or fork");
 if(r.incidentCount===0&&r.incidentHead!==genesis(archiveId))deny("invalid empty archive head");
 const payload=checkpointPayload(r);
 for(const s of cp.signatures){const k=keys.get(s.witnessId);if(!k||!verify(null,payload,k,signature(s)))deny("checkpoint signature mismatch");}
 prior=next;count=r.incidentCount;lastHead=r.incidentHead;
 }
 if(prior!==externalTip||lastHead!==externalHead||count!==externalCount)deny("external checkpoint anchor mismatch");
 return Object.freeze({verdict:"SIGNED_INCIDENT_CHECKPOINT_CHAIN_ONLY",checkpointsChecked:checkpoints.length,incidentCount:count,incidentHead:lastHead,checkpointDigest:prior,authorization:"DENY",releaseAllowed:false});
}
// Caller must authenticate all anchors, pins and forbidden fingerprints off-host.
// Existing v217 audit replays the terminal archive; intermediate signed heads
// are not independently replayed here. Constructor is not read-only.
function verifyIncidentArchive(filename,archiveId,checkpoints,pins,externalTip,externalHead,externalCount,forbidden){
 const signed=verifyCheckpointChain(checkpoints,archiveId,pins,externalTip,externalHead,externalCount,forbidden);
 const db=new DurableSplitViewIncidentRegister(filename,archiveId);
 try{const audited=db.audit(externalHead);
 if(audited.incidentsChecked!==signed.incidentCount||audited.digest!==signed.incidentHead||audited.releaseAllowed!==false)deny("archive audit mismatch");
 return Object.freeze({...signed,verdict:"SIGNED_TERMINAL_INCIDENT_ARCHIVE_AUDIT_ONLY"});
 }finally{db.close();}
}
module.exports={DOMAIN,checkpointGenesis,checkpointPayload,checkpointDigest,verifyCheckpointChain,verifyIncidentArchive};
