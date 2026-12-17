"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {payload,checkpointHash,rootCheckpointDigest}=require("./v192-independent-checkpoint-witness");

const DOMAIN="PALACO-INDUSTRIE/v193/witness-roster-publication/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(message){throw new Error("DENY: "+message);}
function exact(x,names){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid publication evidence shape");
  for(const name of names){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("publication accessor forbidden");
  }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid trusted digest");}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid witness public key");
  let result;try{result=createPublicKey(pem);}catch{deny("invalid witness public key");}
  if(result.type!=="public"||result.asymmetricKeyType!=="ed25519"||
    result.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 witness public key required");
  return result;
}
function sig(value){
  if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid Ed25519 signature");
  const b=Buffer.from(value,"base64");
  if(b.length!==64||b.toString("base64")!==value)deny("noncanonical Ed25519 signature");
  return b;
}
function roster(pins){
  if(!Array.isArray(pins)||pins.length!==2)deny("exactly two independent witness keys required");
  const result=new Map(),fingerprints=new Set();
  for(const p of pins){
    exact(p,["id","publicKeyPem"]);
    if(typeof p.id!=="string"||!ID.test(p.id)||result.has(p.id))deny("invalid or duplicate witness ID");
    const k=key(p.publicKeyPem),fp=hash(k.export({type:"spki",format:"der"}));
    if(fingerprints.has(fp))deny("reused witness public key");
    fingerprints.add(fp);result.set(p.id,{key:k,fingerprint:fp});
  }
  return result;
}
function rosterDescription(pins){
  const item=roster(pins);
  return [...item.entries()].map(([id,k])=>[id,k.fingerprint]).sort((a,b)=>a[0].localeCompare(b[0],"en"));
}
function genesisRosterDigest(registryId,pins){
  if(typeof registryId!=="string"||!ID.test(registryId))deny("invalid registry identity");
  return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",registryId,rosterDescription(pins)]),"utf8"));
}
function transitionPayload(epoch,registryId,previousDigest,newPins){
  if(!Number.isSafeInteger(epoch)||epoch<1||typeof registryId!=="string"||!ID.test(registryId)){
    deny("invalid roster epoch");
  }
  checkDigest(previousDigest);
  return Buffer.from(JSON.stringify([DOMAIN,"ROTATE",registryId,epoch,previousDigest,
    rosterDescription(newPins)]),"utf8");
}
function transitionDigest(transition){
  exact(transition,["epoch","previousDigest","newWitnesses","signatures"]);
  const ordered=transition.signatures.map(s=>{
    exact(s,["witnessId","signature"]);
    if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid witness signer ID");
    sig(s.signature);
    return [s.witnessId,s.signature];
  }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
  return hash(Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",transition.epoch,
    transition.previousDigest,rosterDescription(transition.newWitnesses),ordered]),"utf8"));
}
/**
 * Rotation requires BOTH retiring witnesses and BOTH incoming witnesses to
 * attest to the same transition. Keys/identities never return after retirement.
 * The terminal digest is externally pinned, not sourced from the register.
 */
function verifyRosterHistory(history,registryId,initialPins,externalRosterTip){
  exact(history,["domain","transitions"]);
  if(history.domain!==DOMAIN||!Array.isArray(history.transitions)||
    history.transitions.length>10000)deny("invalid roster history");
  checkDigest(externalRosterTip);
  let current=roster(initialPins);
  const oldKeys=new Set([...current.values()].map(x=>x.fingerprint));
  const oldIds=new Set(current.keys());
  let previous=genesisRosterDigest(registryId,initialPins);
  const epochs=[Object.freeze({epoch:0,pins:initialPins.map(x=>Object.freeze({...x}))})];
  for(let i=0;i<history.transitions.length;i++){
    const transition=history.transitions[i];
    exact(transition,["epoch","previousDigest","newWitnesses","signatures"]);
    if(transition.epoch!==i+1||transition.previousDigest!==previous){
      deny("roster epoch rollback or predecessor fork");
    }
    const next=roster(transition.newWitnesses);
    for(const [id,value] of next){
      if(oldIds.has(id)||oldKeys.has(value.fingerprint))deny("retired witness ID or key reused");
    }
    const bytes=transitionPayload(transition.epoch,registryId,previous,transition.newWitnesses);
    if(!Array.isArray(transition.signatures)||transition.signatures.length!==4){
      deny("four independent rotation signatures required");
    }
    const signers=new Set();
    for(const signature of transition.signatures){
      exact(signature,["witnessId","signature"]);
      if(signers.has(signature.witnessId))deny("duplicate rotation signer");
      signers.add(signature.witnessId);
      const k=current.get(signature.witnessId)||next.get(signature.witnessId);
      if(!k)deny("untrusted rotation signer");
      if(!verify(null,bytes,k.key,sig(signature.signature)))deny("rotation signature mismatch");
    }
    previous=transitionDigest(transition);
    for(const [id,value] of next){oldIds.add(id);oldKeys.add(value.fingerprint);}
    current=next;
    epochs.push(Object.freeze({epoch:i+1,pins:transition.newWitnesses.map(x=>Object.freeze({...x}))}));
  }
  if(previous!==externalRosterTip)deny("external roster end anchor mismatch");
  return Object.freeze({verdict:"HISTORICAL_WITNESS_ROSTER_ONLY",
    epochsChecked:epochs.length,digest:previous,epochs:Object.freeze(epochs)});
}
function publicationPayload(epoch,checkpointDigest,registryId,rosterDigest){
  if(!Number.isSafeInteger(epoch)||epoch<0||typeof registryId!=="string"||!ID.test(registryId)){
    deny("invalid publication epoch or registry");
  }
  checkDigest(checkpointDigest);checkDigest(rosterDigest);
  return Buffer.from(JSON.stringify([DOMAIN,"PUBLICATION",epoch,checkpointDigest,
    registryId,rosterDigest]),"utf8");
}
function verifyCheckpointPublications(publications,history,registryId,initialPins,
  externalRosterTip,externalCheckpointTip){
  const verified=verifyRosterHistory(history,registryId,initialPins,externalRosterTip);
  checkDigest(externalCheckpointTip);
  if(!Array.isArray(publications)||publications.length<1||publications.length>10000){
    deny("checkpoint publications required");
  }
  let previous=rootCheckpointDigest(registryId),sequence=-1,epoch=0;
  let previousRoster=genesisRosterDigest(registryId,initialPins);
  const seen=new Set(),records=[];
  for(const publication of publications){
    exact(publication,["epoch","rosterDigest","checkpoint","publisherSignatures"]);
    if(!Number.isSafeInteger(publication.epoch)||publication.epoch<epoch||
      publication.epoch>=verified.epochs.length)deny("publication roster rollback or invalid epoch");
    // All roster transitions up to this epoch must be externally proven.
    previousRoster=publication.epoch===0?genesisRosterDigest(registryId,initialPins):
      transitionDigest(history.transitions[publication.epoch-1]);
    if(publication.rosterDigest!==previousRoster)deny("publication roster digest mismatch");
    const cp=publication.checkpoint,cpDigest=checkpointHash(cp),record=cp.record;
    if(record.registryId!==registryId||record.sequence<=sequence||
      record.previousCheckpointDigest!==previous)deny("checkpoint publication replay or fork");
    const pins=roster(verified.epochs[publication.epoch].pins);
    const signed=payload(record);
    const signatureIds=new Set();
    for(const signature of cp.signatures){
      if(signatureIds.has(signature.witnessId)||!pins.has(signature.witnessId)){
        deny("retired or untrusted checkpoint witness");
      }
      signatureIds.add(signature.witnessId);
      if(!verify(null,signed,pins.get(signature.witnessId).key,sig(signature.signature))){
        deny("checkpoint witness signature mismatch");
      }
    }
    if(!Array.isArray(publication.publisherSignatures)||publication.publisherSignatures.length!==2){
      deny("two witness publication signatures required");
    }
    const pubBytes=publicationPayload(publication.epoch,cpDigest,registryId,previousRoster);
    const publishers=new Set();
    for(const s of publication.publisherSignatures){
      exact(s,["witnessId","signature"]);
      if(publishers.has(s.witnessId)||!pins.has(s.witnessId)){
        deny("retired or duplicate publisher");
      }
      publishers.add(s.witnessId);
      if(!verify(null,pubBytes,pins.get(s.witnessId).key,sig(s.signature))){
        deny("publication signature mismatch");
      }
    }
    if(seen.has(cpDigest))deny("replayed checkpoint publication");
    seen.add(cpDigest);
    records.push(Object.freeze({sequence:record.sequence,registryDigest:record.registryDigest,
      checkpointDigest:cpDigest,rosterEpoch:publication.epoch}));
    previous=cpDigest;sequence=record.sequence;epoch=publication.epoch;
  }
  if(previous!==externalCheckpointTip)deny("external checkpoint publication tip mismatch");
  return Object.freeze({verdict:"SIGNED_HISTORICAL_PUBLICATIONS_ONLY",
    publicationsChecked:records.length,lastSequence:sequence,lastRosterEpoch:epoch,
    checkpointDigest:previous,rosterDigest:verified.digest,records:Object.freeze(records)});
}
function detectPublishedSplitView(left,right,history,registryId,initialPins,rosterTip,
  leftTip,rightTip){
  const a=verifyCheckpointPublications(left,history,registryId,initialPins,rosterTip,leftTip);
  const b=verifyCheckpointPublications(right,history,registryId,initialPins,rosterTip,rightTip);
  const bySeq=new Map(a.records.map(x=>[x.sequence,x.registryDigest]));
  let divergentSequence=null;
  for(const item of b.records){
    if(bySeq.has(item.sequence)&&bySeq.get(item.sequence)!==item.registryDigest){
      divergentSequence=item.sequence;break;
    }
  }
  return Object.freeze({verdict:divergentSequence===null?
    "NO_PUBLISHED_SPLIT_VIEW_ONLY":"PUBLISHED_SPLIT_VIEW_DETECTED",
    divergentSequence,leftTip:a.checkpointDigest,rightTip:b.checkpointDigest});
}
module.exports={DOMAIN,genesisRosterDigest,transitionPayload,transitionDigest,
  publicationPayload,verifyRosterHistory,verifyCheckpointPublications,detectPublishedSplitView};
