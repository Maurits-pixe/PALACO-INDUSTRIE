"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {checkpointPayload,checkpointDigest,checkpointGenesis,auditArchiveEvidence}=
 require("./v215-independent-durable-receipt-checkpoint-handoff");
const DOMAIN="PALACO-INDUSTRIE/v216/historical-durable-receipt-checkpoint-witness-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external roster or checkpoint anchor");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid historical witness evidence");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("historical witness accessors forbidden");
 }
}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid witness public key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid witness public key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("noncanonical Ed25519 witness public key");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value)){
  deny("invalid historical witness signature");
 }
 const b=Buffer.from(value,"base64");
 if(b.length!==64||b.toString("base64")!==value)deny("noncanonical historical witness signature");
 return b;
}
function fingerprint(k){return hash(k.export({type:"spki",format:"der"}));}
function roster(pins,forbidden=[]){
 if(!Array.isArray(pins)||pins.length!==2)deny("two independently pinned historical witnesses required");
 const out=new Map(),fps=new Set(),blocked=new Set(forbidden);
 for(const p of pins){
  exact(p,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!ID.test(p.id)||out.has(p.id))deny("duplicate witness identity");
  const k=key(p.publicKeyPem),fp=fingerprint(k);
  if(fps.has(fp)||blocked.has(fp))deny("reused or forbidden historical witness key");
  fps.add(fp);out.set(p.id,{key:k,fingerprint:fp});
 }
 return out;
}
function shape(pins,forbidden=[]){
 return [...roster(pins,forbidden)].map(([id,k])=>[id,k.fingerprint])
  .sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
}
function rosterGenesis(archiveId,initialPins){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(JSON.stringify([DOMAIN,"GENESIS",archiveId,shape(initialPins)]));
}
function transitionPayload(archiveId,epoch,previousRosterDigest,newWitnesses){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  !Number.isSafeInteger(epoch)||epoch<1)deny("invalid witness rotation epoch");
 digest(previousRosterDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",archiveId,epoch,
  previousRosterDigest,shape(newWitnesses)]),"utf8");
}
function transitionDigest(event){
 exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
 if(!Array.isArray(event.signatures)||event.signatures.length!==4){
  deny("four transition signatures required");
 }
 const signs=event.signatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid transition signer");
  sig(s.signature);return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 if(new Set(signs.map(s=>s[0])).size!==4)deny("duplicate transition signer");
 return hash(JSON.stringify([DOMAIN,"TRANSITION-HEAD",event.epoch,
  event.previousRosterDigest,shape(event.newWitnesses),signs]));
}
function verifyWitnessHistory(history,archiveId,initialPins,externalRosterTip,forbidden=[]){
 exact(history,["domain","transitions"]);digest(externalRosterTip);
 if(history.domain!==DOMAIN||!Array.isArray(history.transitions)||
  history.transitions.length>10000)deny("invalid witness history");
 let active=roster(initialPins,forbidden),prior=rosterGenesis(archiveId,initialPins);
 const knownIds=new Set(active.keys());
 const knownKeys=new Set([...active.values()].map(v=>v.fingerprint));
 for(const fp of forbidden)if(knownKeys.has(fp))deny("initial witness key conflicts with receipt evidence");
 const epochs=[initialPins];
 for(let i=0;i<history.transitions.length;i++){
  const event=history.transitions[i];
  exact(event,["epoch","previousRosterDigest","newWitnesses","signatures"]);
  if(event.epoch!==i+1||event.previousRosterDigest!==prior){
   deny("historical witness roster rollback, gap or fork");
  }
  const next=roster(event.newWitnesses,[...knownKeys,...forbidden]);
  for(const id of next.keys())if(knownIds.has(id))deny("retired historical witness identity reused");
  const msg=transitionPayload(archiveId,event.epoch,prior,event.newWitnesses);
  if(!Array.isArray(event.signatures)||event.signatures.length!==4){
   deny("four transition signatures required");
  }
  const seen=new Set(),signedOld=new Set(),signedNew=new Set();
  for(const s of event.signatures){
   exact(s,["witnessId","signature"]);
   if(seen.has(s.witnessId))deny("duplicate transition signer");
   seen.add(s.witnessId);
   const fromOld=active.has(s.witnessId),fromNew=next.has(s.witnessId);
   const signer=active.get(s.witnessId)||next.get(s.witnessId);
   if(!signer)deny("untrusted historical transition signer");
   if(!verify(null,msg,signer.key,sig(s.signature))){
    deny("historical witness transition signature mismatch");
   }
   if(fromOld)signedOld.add(s.witnessId);
   if(fromNew)signedNew.add(s.witnessId);
  }
  if(signedOld.size!==2||signedNew.size!==2)deny("incomplete dual-roster transition quorum");
  prior=transitionDigest(event);
  for(const [id,v] of next){knownIds.add(id);knownKeys.add(v.fingerprint);}
  active=next;epochs.push(event.newWitnesses);
 }
 if(prior!==externalRosterTip)deny("external witness roster tip mismatch");
 return Object.freeze({verdict:"HISTORICAL_DURABLE_RECEIPT_WITNESS_ROSTER_ONLY",
  epochsChecked:epochs.length,digest:prior,epochs:Object.freeze(epochs)});
}
function verifyHistoricalHandoffs(handoffs,history,archiveId,initialPins,
 externalRosterTip,externalCheckpointTip,forbidden=[]){
 const checked=verifyWitnessHistory(history,archiveId,initialPins,externalRosterTip,forbidden);
 digest(externalCheckpointTip);
 if(!Array.isArray(handoffs)||!handoffs.length||handoffs.length>10000){
  deny("historical receipt checkpoint handoffs required");
 }
 let prior=checkpointGenesis(archiveId),lastEpoch=0;
 const checkpoints=[];
 for(let i=0;i<handoffs.length;i++){
  const h=handoffs[i];exact(h,["rosterEpoch","checkpoint"]);
  if(!Number.isSafeInteger(h.rosterEpoch)||h.rosterEpoch<lastEpoch||
   h.rosterEpoch>=checked.epochs.length)deny("historical handoff epoch rollback");
  const cp=h.checkpoint,bytes=checkpointPayload(cp.record),current=checkpointDigest(cp);
  if(cp.record.archiveId!==archiveId||cp.record.sequence!==i+1||
   cp.record.previousCheckpointDigest!==prior){
   deny("historical receipt checkpoint replay, gap or fork");
  }
  const keys=roster(checked.epochs[h.rosterEpoch],forbidden),seen=new Set();
  for(const s of cp.signatures){
   if(seen.has(s.witnessId)||!keys.has(s.witnessId)){
    deny("retired or untrusted receipt checkpoint witness");
   }
   seen.add(s.witnessId);
   if(!verify(null,bytes,keys.get(s.witnessId).key,sig(s.signature))){
    deny("historical receipt checkpoint signature mismatch");
   }
  }
  if(seen.size!==2)deny("incomplete historical receipt checkpoint quorum");
  checkpoints.push(cp);prior=current;lastEpoch=h.rosterEpoch;
 }
 if(lastEpoch!==checked.epochs.length-1)deny("unused terminal historical witness transition");
 if(prior!==externalCheckpointTip)deny("external historical receipt checkpoint tip mismatch");
 return Object.freeze({verdict:"HISTORICAL_DURABLE_RECEIPT_HANDOFF_ONLY",
  handoffsChecked:checkpoints.length,rosterDigest:checked.digest,
  checkpointDigest:prior,checkpoints:Object.freeze(checkpoints)});
}
function verifyRotatedArchiveHandoff(filename,archiveId,forensicFile,recoveryFile,
 handoffs,history,initialPins,externalRosterTip,externalCheckpointTip,externalArchiveHead){
 // First authenticate the independently anchored roster and checkpoint chain.
 const signed=verifyHistoricalHandoffs(handoffs,history,archiveId,initialPins,
  externalRosterTip,externalCheckpointTip);
 // Then independently replay ALL persisted v214 records and their v213 proofs.
 const archive=auditArchiveEvidence(filename,archiveId,forensicFile,recoveryFile,
  signed.checkpoints,externalArchiveHead);
 // Enforce separation from all source and receipt keys, including retired epochs.
 verifyHistoricalHandoffs(handoffs,history,archiveId,initialPins,
  externalRosterTip,externalCheckpointTip,archive.forbiddenFingerprints);
 return Object.freeze({verdict:"ROTATED_DURABLE_RECEIPT_ARCHIVE_HANDOFF_ONLY",
  snapshotsChecked:archive.snapshotsChecked,handoffsChecked:signed.handoffsChecked,
  receiptsChecked:archive.receiptsChecked,signaturesChecked:archive.signaturesChecked,
  archiveDigest:archive.archiveDigest,rosterDigest:signed.rosterDigest,
  checkpointDigest:signed.checkpointDigest});
}
module.exports={DOMAIN,rosterGenesis,transitionPayload,transitionDigest,
 verifyWitnessHistory,verifyHistoricalHandoffs,verifyRotatedArchiveHandoff};
