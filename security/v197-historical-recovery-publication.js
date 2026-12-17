"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {checkpointPayload,checkpointDigest,checkpointGenesis}=
  require("./v196-archive-checkpoint-recovery");

const DOMAIN="PALACO-INDUSTRIE/v197/recovery-witness-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovery publication shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("recovery publication accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid recovery publication digest");}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid recovery witness key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid recovery witness key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
    k.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 witness key required");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid signature encoding");
 const b=Buffer.from(value,"base64");
 if(b.length!==64||b.toString("base64")!==value)deny("noncanonical signature encoding");
 return b;
}
function pinsMap(pins){
 if(!Array.isArray(pins)||pins.length!==2)deny("exactly two independent witness keys required");
 const map=new Map(),seen=new Set();
 for(const p of pins){
  exact(p,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!ID.test(p.id)||map.has(p.id))deny("invalid or duplicate witness identity");
  const parsed=key(p.publicKeyPem),fp=hash(parsed.export({type:"spki",format:"der"}));
  if(seen.has(fp))deny("reused witness public key");
  seen.add(fp);map.set(p.id,{key:parsed,fp});
 }
 return map;
}
function rosterShape(pins){
 return [...pinsMap(pins)].map(([id,k])=>[id,k.fp]).sort((a,b)=>a[0].localeCompare(b[0],"en"));
}
function genesisRoster(archiveId,initialPins){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId,rosterShape(initialPins)]),"utf8"));
}
function rotationPayload(archiveId,epoch,previousRosterDigest,nextPins){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(epoch)||epoch<1)deny("invalid rotation epoch or archive");
 checkDigest(previousRosterDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"ROTATE",archiveId,epoch,previousRosterDigest,
  rosterShape(nextPins)]),"utf8");
}
function rotationDigest(event){
 exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
 if(!Array.isArray(event.signatures)||event.signatures.length!==4){
  deny("four rotation signatures required");
 }
 const ordered=event.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid rotation signer");
  sig(s.signature);return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(new Set(ordered.map(x=>x[0])).size!==4)deny("duplicate rotation signer");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"ROTATION-HEAD",event.epoch,
  event.previousRosterDigest,rosterShape(event.newWitnesses),ordered]),"utf8"));
}
function verifyRoster(history,archiveId,initialPins,externalRosterTip){
 exact(history,["domain","transitions"]);
 if(history.domain!==DOMAIN||!Array.isArray(history.transitions)||
  history.transitions.length>10000)deny("invalid historical recovery roster");
 checkDigest(externalRosterTip);
 let current=pinsMap(initialPins),previous=genesisRoster(archiveId,initialPins);
 const knownIds=new Set(current.keys()),knownKeys=new Set([...current.values()].map(x=>x.fp));
 const epochs=[Object.freeze({epoch:0,pins:initialPins.map(x=>Object.freeze({...x}))})];
 for(let i=0;i<history.transitions.length;i++){
  const event=history.transitions[i];
  exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
  if(event.epoch!==i+1||event.previousRosterDigest!==previous){
   deny("historical recovery roster rollback or fork");
  }
  const next=pinsMap(event.newWitnesses);
  for(const [id,k] of next){
   if(knownIds.has(id)||knownKeys.has(k.fp))deny("retired recovery witness reused");
  }
  if(!Array.isArray(event.signatures)||event.signatures.length!==4){
   deny("four rotation signatures required");
  }
  const body=rotationPayload(archiveId,event.epoch,previous,event.newWitnesses),seen=new Set();
  for(const item of event.signatures){
   exact(item,["witnessId","signature"]);
   if(seen.has(item.witnessId))deny("duplicate rotation signer");
   seen.add(item.witnessId);
   const signer=current.get(item.witnessId)||next.get(item.witnessId);
   if(!signer)deny("untrusted rotation signer");
   if(!verify(null,body,signer.key,sig(item.signature))){
    deny("recovery rotation signature mismatch");
   }
  }
  previous=rotationDigest(event);
  for(const [id,k] of next){knownIds.add(id);knownKeys.add(k.fp);}
  current=next;epochs.push(Object.freeze({epoch:i+1,
   pins:event.newWitnesses.map(x=>Object.freeze({...x}))}));
 }
 if(previous!==externalRosterTip)deny("external recovery roster anchor mismatch");
 return Object.freeze({verdict:"HISTORICAL_RECOVERY_ROSTER_ONLY",
  epochsChecked:epochs.length,digest:previous,epochs:Object.freeze(epochs)});
}
function publicationPayload(archiveId,epoch,checkpointHash,rosterDigest){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(epoch)||epoch<0)deny("invalid published recovery identity");
 checkDigest(checkpointHash);checkDigest(rosterDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"PUBLISH",archiveId,epoch,checkpointHash,
  rosterDigest]),"utf8");
}
/**
 * Verify signed historical recovery publications. A publication binds both
 * witness checkpoint signatures and an independently pinned historical roster.
 * Signed publication objects are NOT evidence of network availability.
 */
function verifyRecoveryPublications(publications,history,archiveId,initialPins,
 externalRosterTip,externalCheckpointTip){
 const verified=verifyRoster(history,archiveId,initialPins,externalRosterTip);
 checkDigest(externalCheckpointTip);
 if(!Array.isArray(publications)||publications.length<1||publications.length>10000){
  deny("recovery checkpoint publications required");
 }
 let prior=checkpointGenesis(archiveId),lastSequence=-1,lastEpoch=0;
 const records=[];
 for(const item of publications){
  exact(item,["rosterEpoch","rosterDigest","checkpoint","publisherSignatures"]);
  if(!Number.isSafeInteger(item.rosterEpoch)||item.rosterEpoch<lastEpoch||
    item.rosterEpoch>=verified.epochs.length)deny("recovery publication epoch rollback");
  const rosterTip=item.rosterEpoch===0?genesisRoster(archiveId,initialPins):
   rotationDigest(history.transitions[item.rosterEpoch-1]);
  if(item.rosterDigest!==rosterTip)deny("recovery publication roster mismatch");
  const cp=item.checkpoint,cpHash=checkpointDigest(cp),record=cp.record;
  if(record.archiveId!==archiveId||record.sequence<=lastSequence||
    record.previousCheckpointDigest!==prior){
   deny("recovery checkpoint publication fork or replay");
  }
  const active=pinsMap(verified.epochs[item.rosterEpoch].pins);
  const bytes=checkpointPayload(record),cpSeen=new Set();
  for(const s of cp.signatures){
   if(cpSeen.has(s.witnessId)||!active.has(s.witnessId)){
    deny("retired or untrusted recovery checkpoint signer");
   }
   cpSeen.add(s.witnessId);
   if(!verify(null,bytes,active.get(s.witnessId).key,sig(s.signature))){
    deny("recovery checkpoint signature mismatch");
   }
  }
  if(!Array.isArray(item.publisherSignatures)||item.publisherSignatures.length!==2){
   deny("two recovery publisher signatures required");
  }
  const pbytes=publicationPayload(archiveId,item.rosterEpoch,cpHash,item.rosterDigest);
  const publishers=new Set();
  for(const s of item.publisherSignatures){
   exact(s,["witnessId","signature"]);
   if(publishers.has(s.witnessId)||!active.has(s.witnessId)){
    deny("retired or duplicate recovery publisher");
   }
   publishers.add(s.witnessId);
   if(!verify(null,pbytes,active.get(s.witnessId).key,sig(s.signature))){
    deny("recovery publication signature mismatch");
   }
  }
  records.push(Object.freeze({sequence:record.sequence,archiveDigest:record.archiveDigest,
   checkpointDigest:cpHash,rosterEpoch:item.rosterEpoch}));
  prior=cpHash;lastSequence=record.sequence;lastEpoch=item.rosterEpoch;
 }
 if(prior!==externalCheckpointTip)deny("externally pinned published recovery checkpoint mismatch");
 return Object.freeze({verdict:"HISTORICAL_RECOVERY_PUBLICATIONS_ONLY",
  publicationsChecked:records.length,lastSequence,checkpointDigest:prior,
  rosterDigest:verified.digest,records:Object.freeze(records)});
}
function detectRecoveryPublicationSplitView(left,right,history,archiveId,initialPins,
 rosterTip,leftTip,rightTip){
 const a=verifyRecoveryPublications(left,history,archiveId,initialPins,rosterTip,leftTip);
 const b=verifyRecoveryPublications(right,history,archiveId,initialPins,rosterTip,rightTip);
 const leftBySequence=new Map(a.records.map(x=>[x.sequence,x.archiveDigest]));
 let divergentSequence=null;
 for(const r of b.records){
  if(leftBySequence.has(r.sequence)&&leftBySequence.get(r.sequence)!==r.archiveDigest){
   divergentSequence=r.sequence;break;
  }
 }
 return Object.freeze({verdict:divergentSequence===null?
  "NO_RECOVERY_PUBLICATION_CONFLICT_ONLY":"RECOVERY_PUBLICATION_SPLIT_VIEW_DETECTED",
  divergentSequence,leftTip:a.checkpointDigest,rightTip:b.checkpointDigest});
}
module.exports={DOMAIN,genesisRoster,rotationPayload,rotationDigest,publicationPayload,
 verifyRoster,verifyRecoveryPublications,detectRecoveryPublicationSplitView};
