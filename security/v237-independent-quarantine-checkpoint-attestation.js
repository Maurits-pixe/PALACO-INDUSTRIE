"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {DatabaseSync}=require("node:sqlite");
const fs=require("node:fs"),path=require("node:path");
const quarantine=require("./v236-durable-witness-quarantine-registry");
const DOMAIN="PALACO-INDUSTRIE/v237/quarantine-checkpoint/1";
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
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid attestor key");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid attestor key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical attestor key");
 return {k,fp:hash(k.export({type:"spki",format:"der"}))};
}
function policy(archiveId,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin){
 const q=quarantine.policyDigest(archiveId,witnessPins,epochs,forbidden,initialPin,witnessPin);
 if(!Array.isArray(attestors)||attestors.length!==2)deny("two attestors required");
 const blocked=new Set(forbidden),identities=new Set(),keys=new Map(),rows=[];
 for(const p of [...witnessPins,...epochs.flatMap(e=>e.pins)]){blocked.add(key(p).fp);identities.add(p.id);}
 for(const p of attestors){const {k,fp}=key(p);
 if(blocked.has(fp)||identities.has(p.id)||keys.has(p.id))deny("non-independent attestor");
 blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return {quarantinePolicy:q,keys,anchor:hash(JSON.stringify([DOMAIN,"ATTESTORS",id(archiveId),q,rows]))};
}
function attestorRosterDigest(...args){return policy(...args).anchor;}
function genesis(archiveId,quarantinePolicy,attestorPin){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId),digest(quarantinePolicy),digest(attestorPin)]));}
function checkpointPayload(r){
 exact(r,["archiveId","sequence","previous","incidentCount","incidentHead","quarantinePolicy","attestorRosterDigest"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.incidentCount)||r.incidentCount<0||r.incidentCount>1000)deny("invalid checkpoint position");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",id(r.archiveId),r.sequence,digest(r.previous),r.incidentCount,digest(r.incidentHead),digest(r.quarantinePolicy),digest(r.attestorRosterDigest)]));
}
function checkpointDigest(cp){return hash(JSON.stringify([DOMAIN,"SIGNED_CHECKPOINT",checkpointPayload(cp.record).toString("base64"),cp.signatures.map(s=>[s.attestorId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]));}
function verifyChain(archiveId,chain,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin,attestorPin,terminalPin){
 const p=policy(archiveId,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin);
 if(p.anchor!==attestorPin)deny("attestor anchor mismatch");
 digest(terminalPin);
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000)deny("invalid checkpoint chain");
 let previous=genesis(archiveId,p.quarantinePolicy,attestorPin),lastCount=-1,lastHead=null;const positions=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];exact(cp,["record","signatures"]);const r=cp.record,payload=checkpointPayload(r);
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previous!==previous||r.incidentCount<lastCount||r.quarantinePolicy!==p.quarantinePolicy||r.attestorRosterDigest!==attestorPin||(r.incidentCount===lastCount&&r.incidentHead!==lastHead)||(r.incidentCount===0&&r.incidentHead!==quarantine.genesis(archiveId,p.quarantinePolicy)))deny("checkpoint continuity mismatch");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two attestor signatures required");
 const seen=new Set();
 for(const s of cp.signatures){exact(s,["attestorId","signature"]);
 if(!p.keys.has(s.attestorId)||seen.has(s.attestorId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid attestor signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,p.keys.get(s.attestorId),b))deny("attestor signature mismatch");
 seen.add(s.attestorId);}
 previous=checkpointDigest(cp);lastCount=r.incidentCount;lastHead=r.incidentHead;
 positions.push(Object.freeze({sequence:r.sequence,statementDigest:hash(payload),incidentCount:lastCount,incidentHead:lastHead}));
 }
 if(previous!==terminalPin)deny("checkpoint tip mismatch");
 return Object.freeze({positions:Object.freeze(positions),quarantinePolicy:p.quarantinePolicy,checkpointsChecked:chain.length,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
// Caller supplies independently authenticated policy, checkpoint tip and current
// incident head. Database must be frozen during the separate read-only passes.
function auditAttestedQuarantine(filename,archiveId,head,count,chain,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin,attestorPin,terminalPin){
 const v=verifyChain(archiveId,chain,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin,attestorPin,terminalPin);
 const last=v.positions[v.positions.length-1];
 if(last.incidentCount!==count||last.incidentHead!==head)deny("terminal checkpoint binding mismatch");
 const a=quarantine.auditQuarantine(filename,archiveId,v.quarantinePolicy,head,count,witnessPins,epochs,forbidden,initialPin,witnessPin);
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe archive path");
 const db=new DatabaseSync(filename,{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const h=db.prepare("SELECT * FROM v236_head LIMIT 2").all();
 if(h.length!==1||h[0].archive_id!==archiveId||h[0].policy!==v.quarantinePolicy||h[0].sequence!==count||h[0].digest!==head)deny("archive changed during audit");
 for(const p of v.positions){
 const expected=p.incidentCount===0?quarantine.genesis(archiveId,v.quarantinePolicy):db.prepare("SELECT digest FROM v236_incidents WHERE sequence=?").get(p.incidentCount)?.digest;
 if(expected!==p.incidentHead)deny("historical checkpoint prefix mismatch");
 }
 db.exec("COMMIT");
 return Object.freeze({...a,checkpointsChecked:v.checkpointsChecked,attestorSignaturesChecked:v.checkpointsChecked*2,historicalPrefixesChecked:true,externalCustodyVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
function compareCheckpointViews(archiveId,left,right,attestors,witnessPins,epochs,forbidden,initialPin,witnessPin,attestorPin,leftTip,rightTip){
 const args=[attestors,witnessPins,epochs,forbidden,initialPin,witnessPin,attestorPin];
 const a=verifyChain(archiveId,left,...args,leftTip),b=verifyChain(archiveId,right,...args,rightTip);
 let conflictSequence=null;
 for(let i=0;i<Math.min(a.positions.length,b.positions.length);i++)if(a.positions[i].statementDigest!==b.positions[i].statementDigest){conflictSequence=i+1;break;}
 const incidentId=conflictSequence===null?null:hash(JSON.stringify([DOMAIN,"SPLIT_VIEW",archiveId,attestorPin,conflictSequence,[a.positions[conflictSequence-1].statementDigest,b.positions[conflictSequence-1].statementDigest].sort()]));
 return Object.freeze({verdict:conflictSequence===null?"CHECKPOINT_VIEWS_PREFIX_COMPATIBLE_ONLY":"QUARANTINE_CHECKPOINT_SPLIT_VIEW_REQUIRED",conflictSequence,incidentId,incidentPersisted:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,genesis,attestorRosterDigest,checkpointPayload,checkpointDigest,verifyChain,auditAttestedQuarantine,compareCheckpointViews};
