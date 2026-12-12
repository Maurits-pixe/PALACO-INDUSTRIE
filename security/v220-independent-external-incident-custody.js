"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {checkpointDigest,verifyCheckpointChain}=require("./v218-independent-incident-checkpoint-attestation");
const {replayHistoricalIncidentCheckpoints}=require("./v219-read-only-historical-incident-checkpoint-replay");
const DOMAIN="PALACO-INDUSTRIE/v220/external-incident-custody/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function receiptGenesis(archiveId){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId)]));}
function receiptPayload(r){
 exact(r,["domain","archiveId","sequence","checkpointDigest","incidentHead","incidentCount","previousReceipt"]);
 if(r.domain!==DOMAIN||!Number.isSafeInteger(r.sequence)||r.sequence<1||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0)deny("invalid receipt counters");
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",id(r.archiveId),r.sequence,digest(r.checkpointDigest),digest(r.incidentHead),r.incidentCount,digest(r.previousReceipt)]));
}
function signature(s){
 exact(s,["custodianId","signature"]);id(s.custodianId);
 if(typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid signature encoding");
 const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature)deny("noncanonical signature");return b;
}
function receiptDigest(receipt){
 exact(receipt,["record","signatures"]);const payload=receiptPayload(receipt.record);
 if(!Array.isArray(receipt.signatures)||receipt.signatures.length!==2)deny("two custody signatures required");
 const pairs=receipt.signatures.map(s=>{const b=signature(s);return [s.custodianId,b.toString("base64")];}).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 if(pairs[0][0]===pairs[1][0])deny("duplicate custodian");
 return hash(JSON.stringify([DOMAIN,"SIGNED",payload.toString("base64"),pairs]));
}
function key(p){
 exact(p,["id","publicKeyPem"]);id(p.id);
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid key");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical Ed25519 key");
 return {k,fp:hash(k.export({type:"spki",format:"der"}))};
}
function custodyTrust(pins,witnessPins,forbidden){
 if(!Array.isArray(pins)||pins.length!==2||!Array.isArray(witnessPins)||witnessPins.length!==2||!Array.isArray(forbidden))deny("independent custody pins required");
 const ids=new Set(),fps=new Set(forbidden.map(digest)),out=new Map();
 for(const p of witnessPins){const {fp}=key(p);ids.add(p.id);fps.add(fp);}
 for(const p of pins){const {k,fp}=key(p);if(ids.has(p.id)||fps.has(fp))deny("custody identity or key reuse");ids.add(p.id);fps.add(fp);out.set(p.id,k);}
 return out;
}
// All external pins, forbidden fingerprints and tips must be authenticated
// independently by the caller. Signed claims do not prove physical retention.
function verifyCustodyReceipts(archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,receipts,custodianPins,receiptTip,forbidden){
 const checked=verifyCheckpointChain(checkpoints,archiveId,witnessPins,checkpointTip,incidentHead,incidentCount,forbidden);
 digest(receiptTip);
 const trust=custodyTrust(custodianPins,witnessPins,forbidden);
 if(!Array.isArray(receipts)||receipts.length!==checkpoints.length)deny("missing or surplus custody receipts");
 let prior=receiptGenesis(archiveId);
 for(let i=0;i<receipts.length;i++){
 const receipt=receipts[i],next=receiptDigest(receipt),r=receipt.record,cp=checkpoints[i];
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previousReceipt!==prior||r.checkpointDigest!==checkpointDigest(cp)||r.incidentHead!==cp.record.incidentHead||r.incidentCount!==cp.record.incidentCount)deny("custody receipt binding or continuity mismatch");
 const payload=receiptPayload(r);
 for(const s of receipt.signatures){const k=trust.get(s.custodianId);if(!k||!verify(null,payload,k,signature(s)))deny("custody signature mismatch");}
 prior=next;
 }
 if(prior!==receiptTip)deny("external custody tip mismatch");
 return Object.freeze({...checked,verdict:"SIGNED_EXTERNAL_CUSTODY_CLAIMS_ONLY",receiptsChecked:receipts.length,custodyDigest:prior,actualExternalRetentionVerified:false,authorization:"DENY",releaseAllowed:false});
}
function verifyIncidentCustody(filename,archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,receipts,custodianPins,receiptTip,forbidden){
 const signed=verifyCustodyReceipts(archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,receipts,custodianPins,receiptTip,forbidden);
 const replay=replayHistoricalIncidentCheckpoints(filename,archiveId,checkpoints,witnessPins,checkpointTip,incidentHead,incidentCount,forbidden);
 if(replay.checkpointsReplayed!==signed.receiptsChecked||replay.incidentsChecked!==signed.incidentCount||replay.releaseAllowed!==false)deny("custody replay mismatch");
 return Object.freeze({...signed,verdict:"SIGNED_CUSTODY_CLAIMS_AND_LOCAL_REPLAY_ONLY",incidentsChecked:replay.incidentsChecked,checkpointsReplayed:replay.checkpointsReplayed});
}
module.exports={DOMAIN,receiptGenesis,receiptPayload,receiptDigest,verifyCustodyReceipts,verifyIncidentCustody};
