"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const hist=require("./v233-historical-recovery-signature-audit");
const DOMAIN="PALACO-INDUSTRIE/v234/reviewer-succession/1";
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
function genesis(archiveId,initialRosterDigest){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId),digest(initialRosterDigest)]));}
function transitionPayload(r){
 exact(r,["archiveId","startSequence","oldRosterDigest","newRosterDigest","previousTransition"]);
 if(!Number.isSafeInteger(r.startSequence)||r.startSequence<2||r.startSequence>10000)deny("invalid transition sequence");
 return Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",id(r.archiveId),r.startSequence,digest(r.oldRosterDigest),digest(r.newRosterDigest),digest(r.previousTransition)]));
}
function checkpointPayload(r){
 exact(r,["archiveId","proposalCount","proposalHead","rosterDigest","transitionHead"]);
 if(!Number.isSafeInteger(r.proposalCount)||r.proposalCount<0||r.proposalCount>10000)deny("invalid checkpoint count");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",id(r.archiveId),r.proposalCount,digest(r.proposalHead),digest(r.rosterDigest),digest(r.transitionHead)]));
}
function quorum(payload,signatures,pins){
 if(!Array.isArray(signatures)||signatures.length!==2)deny("two signatures required");
 const keys=new Map(pins.map(p=>[p.id,createPublicKey(p.publicKeyPem)])),seen=new Set();
 for(const s of signatures){
 exact(s,["reviewerId","signature"]);
 if(!keys.has(s.reviewerId)||seen.has(s.reviewerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,keys.get(s.reviewerId),b))deny("signature mismatch");
 seen.add(s.reviewerId);
 }
 return signatures.map(s=>[s.reviewerId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
}
function transitionDigest(t){
 const p=transitionPayload(t.record);
 const sorted=s=>s.map(x=>[x.reviewerId,x.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return hash(JSON.stringify([DOMAIN,"SIGNED_TRANSITION",p.toString("base64"),sorted(t.oldSignatures),sorted(t.newSignatures)]));
}
// Initial roster, final transition tip and final roster digest require
// independent authentication. Sequence boundaries are not trusted timestamps.
function verifySuccession(archiveId,epochs,forbidden,transitions,initialPin,terminalPin,rosterPin){
 digest(initialPin);digest(terminalPin);digest(rosterPin);
 if(!Array.isArray(epochs)||!epochs.length||!Array.isArray(transitions)||transitions.length!==epochs.length-1)deny("incomplete succession");
 const full=hist.rosterDigest(archiveId,epochs,forbidden);
 if(full!==rosterPin)deny("roster anchor mismatch");
 const initial=hist.rosterDigest(archiveId,epochs.slice(0,1),forbidden);
 if(initial!==initialPin)deny("initial roster mismatch");
 let previous=genesis(archiveId,initial),old=initial;
 for(let i=1;i<epochs.length;i++){
 const t=transitions[i-1];exact(t,["record","oldSignatures","newSignatures"]);
 const r=t.record,p=transitionPayload(r),next=hist.rosterDigest(archiveId,epochs.slice(0,i+1),forbidden);
 if(r.archiveId!==archiveId||r.startSequence!==epochs[i].startSequence||r.oldRosterDigest!==old||r.newRosterDigest!==next||r.previousTransition!==previous)deny("transition continuity mismatch");
 quorum(p,t.oldSignatures,epochs[i-1].pins);quorum(p,t.newSignatures,epochs[i].pins);
 previous=transitionDigest(t);old=next;
 }
 if(previous!==terminalPin)deny("transition tip mismatch");
 return Object.freeze({transitionHead:previous,rosterDigest:full,transitionsChecked:transitions.length,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function auditSignedCheckpoint(filename,archiveId,head,count,epochs,forbidden,transitions,initialPin,terminalPin,rosterPin,checkpoint){
 const succession=verifySuccession(archiveId,epochs,forbidden,transitions,initialPin,terminalPin,rosterPin);
 exact(checkpoint,["record","signatures"]);const r=checkpoint.record,p=checkpointPayload(r);
 if(r.archiveId!==archiveId||r.proposalCount!==count||r.proposalHead!==head||r.rosterDigest!==rosterPin||r.transitionHead!==terminalPin)deny("checkpoint binding mismatch");
 if(epochs[epochs.length-1].startSequence>count+1)deny("future reviewer generation");
 quorum(p,checkpoint.signatures,epochs[epochs.length-1].pins);
 const audit=hist.auditHistoricalRecoverySignatures(filename,archiveId,head,count,epochs,forbidden,rosterPin);
 return Object.freeze({...audit,...succession,checkpointSignaturesChecked:2,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,genesis,transitionPayload,transitionDigest,checkpointPayload,verifySuccession,auditSignedCheckpoint};
