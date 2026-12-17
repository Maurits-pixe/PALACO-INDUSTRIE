"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {checkpointPayload,checkpointDigest,checkpointGenesis}=
 require("./v210-independent-forensic-publication-archive-handoff");

const DOMAIN="PALACO-INDUSTRIE/v211/historical-publication-checkpoint-witness/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid historical publication handoff evidence");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("historical publication accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid independent history anchor");}
function pub(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid witness public key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid witness public key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("noncanonical Ed25519 witness public key");
 return k;
}
function signature(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid witness signature");
 const bytes=Buffer.from(value,"base64");
 if(bytes.length!==64||bytes.toString("base64")!==value)deny("noncanonical witness signature");
 return bytes;
}
function pinsMap(pins){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned publication checkpoint witnesses required");
 const result=new Map(),fingerprints=new Set();
 for(const entry of pins){
  exact(entry,["id","publicKeyPem"]);
  if(typeof entry.id!=="string"||!ID.test(entry.id)||result.has(entry.id)){
   deny("invalid or duplicate publication checkpoint witness");
  }
  const key=pub(entry.publicKeyPem),fp=hash(key.export({type:"spki",format:"der"}));
  if(fingerprints.has(fp))deny("publication checkpoint witness public key reused");
  result.set(entry.id,{key,fingerprint:fp});fingerprints.add(fp);
 }
 return result;
}
function rosterShape(pins){
 return [...pinsMap(pins)].map(([id,k])=>[id,k.fingerprint])
  .sort((a,b)=>a[0].localeCompare(b[0],"en"));
}
function rosterGenesis(archiveId,initialPins){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid publication archive identity");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId,rosterShape(initialPins)]),"utf8"));
}
function transitionPayload(archiveId,epoch,previousRosterDigest,newWitnesses){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(epoch)||epoch<1)deny("invalid historical witness epoch");
 digest(previousRosterDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",archiveId,epoch,
  previousRosterDigest,rosterShape(newWitnesses)]),"utf8");
}
function transitionDigest(event){
 exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
 if(!Array.isArray(event.signatures)||event.signatures.length!==4){
  deny("four transition signatures required");
 }
 const signs=event.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid transition signer");
  signature(s.signature);return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(new Set(signs.map(x=>x[0])).size!==4)deny("duplicate transition signer");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"TRANSITION-HEAD",event.epoch,
  event.previousRosterDigest,rosterShape(event.newWitnesses),signs]),"utf8"));
}
function verifyWitnessHistory(history,archiveId,initialPins,externalRosterTip){
 exact(history,["domain","transitions"]);
 if(history.domain!==DOMAIN||!Array.isArray(history.transitions)||
  history.transitions.length>10000)deny("invalid witness transition history");
 digest(externalRosterTip);
 let current=pinsMap(initialPins),previous=rosterGenesis(archiveId,initialPins);
 const knownIds=new Set(current.keys()),knownKeys=new Set([...current.values()].map(x=>x.fingerprint));
 const epochs=[Object.freeze({epoch:0,pins:initialPins.map(x=>Object.freeze({...x}))})];
 for(let i=0;i<history.transitions.length;i++){
  const event=history.transitions[i];
  exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
  if(event.epoch!==i+1||event.previousRosterDigest!==previous){
   deny("historical witness roster rollback or fork");
  }
  const next=pinsMap(event.newWitnesses);
  for(const [id,key] of next){
   if(knownIds.has(id)||knownKeys.has(key.fingerprint))deny("retired publication checkpoint witness reused");
  }
  if(!Array.isArray(event.signatures)||event.signatures.length!==4){
   deny("four transition signatures required");
  }
  const message=transitionPayload(archiveId,event.epoch,previous,event.newWitnesses);
  const seen=new Set();
  for(const item of event.signatures){
   exact(item,["witnessId","signature"]);
   if(seen.has(item.witnessId))deny("duplicate transition signer");
   seen.add(item.witnessId);
   const signer=current.get(item.witnessId)||next.get(item.witnessId);
   if(!signer)deny("untrusted transition signer");
   if(!verify(null,message,signer.key,signature(item.signature))){
    deny("historical witness transition signature mismatch");
   }
  }
  previous=transitionDigest(event);
  for(const [id,key] of next){knownIds.add(id);knownKeys.add(key.fingerprint);}
  current=next;
  epochs.push(Object.freeze({epoch:i+1,pins:event.newWitnesses.map(x=>Object.freeze({...x}))}));
 }
 if(previous!==externalRosterTip)deny("external witness roster anchor mismatch");
 return Object.freeze({verdict:"HISTORICAL_PUBLICATION_WITNESS_ROSTER_ONLY",
  epochsChecked:epochs.length,digest:previous,epochs:Object.freeze(epochs)});
}
/**
 * v210 checkpoints remain unchanged. v211 records the active roster epoch next
 * to each one. The pinned external roster tip and checkpoint tip are separate.
 */
function verifyHistoricalHandoffs(handoffs,history,archiveId,initialPins,
 externalRosterTip,externalCheckpointTip){
 const verified=verifyWitnessHistory(history,archiveId,initialPins,externalRosterTip);
 digest(externalCheckpointTip);
 if(!Array.isArray(handoffs)||!handoffs.length||handoffs.length>10000){
  deny("signed historical archive handoffs required");
 }
 let previous=checkpointGenesis(archiveId),lastSequence=-1,lastEpoch=0;
 const records=[];
 for(const handoff of handoffs){
  exact(handoff,["rosterEpoch","checkpoint"]);
  if(!Number.isSafeInteger(handoff.rosterEpoch)||handoff.rosterEpoch<lastEpoch||
   handoff.rosterEpoch>=verified.epochs.length)deny("historical publication handoff epoch rollback");
  const cp=handoff.checkpoint,body=checkpointPayload(cp.record),cpHash=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence<=lastSequence||
   cp.record.previousCheckpointDigest!==previous){
   deny("historical publication handoff checkpoint rollback or fork");
  }
  const pinned=pinsMap(verified.epochs[handoff.rosterEpoch].pins),seen=new Set();
  for(const s of cp.signatures){
   if(seen.has(s.witnessId)||!pinned.has(s.witnessId)){
    deny("retired or untrusted checkpoint witness");
   }
   seen.add(s.witnessId);
   if(!verify(null,body,pinned.get(s.witnessId).key,signature(s.signature))){
    deny("historical checkpoint signature mismatch");
   }
  }
  records.push(Object.freeze({sequence:cp.record.sequence,
   archiveDigest:cp.record.archiveDigest,publicationTip:cp.record.publicationTip,
   publicationsChecked:cp.record.publicationsChecked,
   reportDigest:cp.record.reportDigest,
   forensicArchiveDigest:cp.record.forensicArchiveDigest,
   rosterEpoch:handoff.rosterEpoch,checkpointDigest:cpHash}));
  previous=cpHash;lastSequence=cp.record.sequence;lastEpoch=handoff.rosterEpoch;
 }
 if(previous!==externalCheckpointTip)deny("external historical checkpoint tip mismatch");
 return Object.freeze({verdict:"HISTORICAL_PUBLICATION_HANDOFF_ONLY",
  handoffsChecked:records.length,lastSequence,checkpointDigest:previous,
  rosterDigest:verified.digest,records:Object.freeze(records)});
}
function detectHistoricalHandoffSplitView(left,right,history,archiveId,initialPins,
 rosterTip,leftTip,rightTip){
 const a=verifyHistoricalHandoffs(left,history,archiveId,initialPins,rosterTip,leftTip);
 const b=verifyHistoricalHandoffs(right,history,archiveId,initialPins,rosterTip,rightTip);
 const seen=new Map(a.records.map(x=>[x.sequence,x]));
 let divergence=null;
 for(const x of b.records){
  const old=seen.get(x.sequence);
  if(old&&(old.archiveDigest!==x.archiveDigest||
   old.publicationTip!==x.publicationTip||
   old.publicationsChecked!==x.publicationsChecked||
   old.reportDigest!==x.reportDigest||
   old.forensicArchiveDigest!==x.forensicArchiveDigest)){
   divergence=x.sequence;break;
  }
 }
 return Object.freeze({verdict:divergence===null?
  "NO_PUBLICATION_HANDOFF_CONFLICT_ONLY":"PUBLICATION_HANDOFF_SPLIT_VIEW_DETECTED",
  divergentSequence:divergence,leftTip:a.checkpointDigest,rightTip:b.checkpointDigest});
}
module.exports={DOMAIN,rosterGenesis,transitionPayload,transitionDigest,
 verifyWitnessHistory,verifyHistoricalHandoffs,detectHistoricalHandoffSplitView};
