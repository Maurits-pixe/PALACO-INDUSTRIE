"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const succession=require("./v234-signed-reviewer-succession");
const hist=require("./v233-historical-recovery-signature-audit");
const DOMAIN="PALACO-INDUSTRIE/v235/independent-checkpoint-witness/1";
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
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid witness key");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid witness key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical witness key");
 return {k,fp:hash(k.export({type:"spki",format:"der"}))};
}
function witnesses(archiveId,pins,epochs,forbidden){
 hist.rosterDigest(archiveId,epochs,forbidden);
 if(!Array.isArray(pins)||pins.length!==2)deny("two witness pins required");
 const blocked=new Set(forbidden),reviewerIds=new Set(),keys=new Map();
 for(const e of epochs)for(const p of e.pins){blocked.add(key(p).fp);reviewerIds.add(p.id);}
 const rows=[];
 for(const p of pins){const {k,fp}=key(p);
 if(blocked.has(fp)||reviewerIds.has(p.id)||keys.has(p.id))deny("non-independent witness");
 blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return {keys,anchor:hash(JSON.stringify([DOMAIN,"WITNESSES",id(archiveId),rows]))};
}
function witnessRosterDigest(archiveId,pins,epochs,forbidden){return witnesses(archiveId,pins,epochs,forbidden).anchor;}
function genesis(archiveId,initialRoster,witnessRoster){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId),digest(initialRoster),digest(witnessRoster)]));}
function witnessPayload(r){
 exact(r,["archiveId","sequence","previous","proposalCount","proposalHead","rosterDigest","transitionHead","reviewerCheckpointDigest","witnessRosterDigest"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>10000||!Number.isSafeInteger(r.proposalCount)||r.proposalCount<0||r.proposalCount>10000)deny("invalid checkpoint position");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",id(r.archiveId),r.sequence,digest(r.previous),r.proposalCount,digest(r.proposalHead),digest(r.rosterDigest),digest(r.transitionHead),digest(r.reviewerCheckpointDigest),digest(r.witnessRosterDigest)]));
}
function reviewerCheckpointDigest(cp){
 exact(cp,["record","signatures"]);
 const payload=succession.checkpointPayload(cp.record);
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("invalid reviewer checkpoint");
 const sigs=cp.signatures.map(s=>{exact(s,["reviewerId","signature"]);return [id(s.reviewerId),s.signature];}).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return hash(JSON.stringify([DOMAIN,"REVIEWER_CHECKPOINT",payload.toString("base64"),sigs]));
}
function checkpointDigest(cp){return hash(JSON.stringify([DOMAIN,"SIGNED_WITNESS_CHECKPOINT",witnessPayload(cp.record).toString("base64"),cp.signatures.map(s=>[s.witnessId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]));}
function verifyChain(archiveId,chain,pins,epochs,forbidden,initialRoster,witnessPin,terminalPin){
 const w=witnesses(archiveId,pins,epochs,forbidden);
 if(w.anchor!==witnessPin||hist.rosterDigest(archiveId,epochs.slice(0,1),forbidden)!==initialRoster)deny("witness or initial roster anchor mismatch");
 digest(terminalPin);
 if(!Array.isArray(chain)||chain.length<1||chain.length>10000)deny("invalid checkpoint chain");
 let previous=genesis(archiveId,initialRoster,witnessPin),count=-1;const positions=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];exact(cp,["record","signatures"]);const r=cp.record,payload=witnessPayload(r);
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previous!==previous||r.proposalCount<count||r.witnessRosterDigest!==witnessPin)deny("checkpoint continuity mismatch");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two witness signatures required");
 const seen=new Set();
 for(const s of cp.signatures){
 exact(s,["witnessId","signature"]);
 if(!w.keys.has(s.witnessId)||seen.has(s.witnessId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid witness signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,w.keys.get(s.witnessId),b))deny("witness signature mismatch");
 seen.add(s.witnessId);
 }
 previous=checkpointDigest(cp);count=r.proposalCount;positions.push(Object.freeze({sequence:r.sequence,digest:previous,statementDigest:hash(payload)}));
 }
 if(previous!==terminalPin)deny("checkpoint tip mismatch");
 return Object.freeze({positions:Object.freeze(positions),head:previous,checkpointsChecked:chain.length,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function auditWitnessedCheckpoint(filename,archiveId,head,count,epochs,forbidden,transitions,initialPin,transitionTip,rosterPin,reviewerCheckpoint,chain,pins,witnessPin,terminalPin){
 const w=verifyChain(archiveId,chain,pins,epochs,forbidden,initialPin,witnessPin,terminalPin);
 const last=chain[chain.length-1].record;
 if(last.proposalCount!==count||last.proposalHead!==head||last.rosterDigest!==rosterPin||last.transitionHead!==transitionTip||last.reviewerCheckpointDigest!==reviewerCheckpointDigest(reviewerCheckpoint))deny("terminal witness binding mismatch");
 const a=succession.auditSignedCheckpoint(filename,archiveId,head,count,epochs,forbidden,transitions,initialPin,transitionTip,rosterPin,reviewerCheckpoint);
 return Object.freeze({...a,witnessCheckpointsChecked:w.checkpointsChecked,witnessSignaturesChecked:w.checkpointsChecked*2,historicalReviewerCheckpointsReplayed:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
// Both tips and the common witness policy must be independently authenticated.
// This detects witness equivocation, not proof of validity of both source archives.
function compareWitnessViews(archiveId,left,right,pins,epochs,forbidden,initialPin,witnessPin,leftTip,rightTip){
 const a=verifyChain(archiveId,left,pins,epochs,forbidden,initialPin,witnessPin,leftTip),b=verifyChain(archiveId,right,pins,epochs,forbidden,initialPin,witnessPin,rightTip);
 const n=Math.min(a.positions.length,b.positions.length);let conflict=null;
 for(let i=0;i<n;i++)if(a.positions[i].statementDigest!==b.positions[i].statementDigest){conflict=i+1;break;}
 const incidentId=conflict===null?null:hash(JSON.stringify([DOMAIN,"SPLIT_VIEW",archiveId,witnessPin,conflict,[a.positions[conflict-1].statementDigest,b.positions[conflict-1].statementDigest].sort()]));
 return Object.freeze({verdict:conflict===null?"WITNESS_VIEWS_PREFIX_COMPATIBLE_ONLY":"WITNESS_SPLIT_VIEW_QUARANTINE_REQUIRED",conflictSequence:conflict,incidentId,incidentPersisted:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,witnessRosterDigest,genesis,witnessPayload,reviewerCheckpointDigest,checkpointDigest,verifyChain,auditWitnessedCheckpoint,compareWitnessViews};
