"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {audit: auditCheckpoint}=require("./v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-recovery-ledger-reopening-checkpoint-witness-rotation/1";
const hash=x=>createHash("sha256").update(x).digest("hex");
const GENESIS=hash(JSON.stringify([DOMAIN,"GENESIS"]));
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid rotation digest");return x;}
function rev(x){if(!Number.isSafeInteger(x)||x<1||x>4096)deny("invalid rotation revision");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid rotation record");
 const out={};for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d))deny("invalid rotation record");out[k]=d.value;}return Object.freeze(out);
}
function array(x,min,max){
 if(!Array.isArray(x))deny("invalid rotation array");
 const n=Object.getOwnPropertyDescriptor(x,"length")?.value;
 if(!Number.isInteger(n)||n<min||n>max)deny("invalid rotation array budget");
 const rows=[];for(let i=0;i<n;i++){const d=Object.getOwnPropertyDescriptor(x,String(i));if(!d||!d.enumerable||!("value" in d))deny("invalid rotation array position");rows.push(d.value);}return Object.freeze(rows);
}
function roster(pins){
 const keys=new Map(),fps=new Set(),rows=[];
 for(const raw of array(pins,2,2)){
  const p=snapshot(raw,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(p.id)||keys.has(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>4096)deny("invalid rotation witness");
  const key=createPublicKey(p.publicKeyPem);
  if(key.asymmetricKeyType!=="ed25519")deny("invalid rotation witness key type");
  const fp=hash(key.export({type:"spki",format:"der"}));if(fps.has(fp))deny("duplicate rotation witness key");
  fps.add(fp);keys.set(p.id,{key,fp});rows.push([p.id,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:1);
 return {digest:hash(JSON.stringify([DOMAIN,"ROSTER",rows])),keys,fps};
}
const FIELDS=Object.freeze(["registryId","revision","previousDigest","checkpointDigest","previousRosterDigest","nextRosterDigest"]);
function encode(r){return Buffer.from(JSON.stringify([DOMAIN,"TRANSITION",hex(r.registryId),rev(r.revision),hex(r.previousDigest),hex(r.checkpointDigest),hex(r.previousRosterDigest),hex(r.nextRosterDigest)]));}
function payload(record){return encode(snapshot(record,FIELDS));}
function rosterDigest(pins){return roster(pins).digest;}
function verifyPair(input,keys,bytes){
 const seen=new Set();
 for(const raw of array(input,2,2)){
  const s=snapshot(raw,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!keys.has(s.witnessId)||seen.has(s.witnessId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid rotation signature");
  const sig=Buffer.from(s.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,bytes,keys.get(s.witnessId).key,sig))deny("rotation signature mismatch");
  seen.add(s.witnessId);
 }
}
// Separate versioned history format. External genesis roster and exact head are mandatory.
// Retired key fingerprints cannot reappear in this anchored history; identity names may persist.
// This verifies signed transitions, not organizational witness independence or local write authorization.
function audit(path,registryId,initialPins,expectedInitialRosterDigest,history,expectedRevision,expectedHeadDigest){
 hex(registryId);rev(expectedRevision);hex(expectedHeadDigest);
 let current=roster(initialPins);
 if(current.digest!==hex(expectedInitialRosterDigest))deny("initial rotation roster anchor mismatch");
 const entries=array(history,1,4096);if(entries.length!==expectedRevision)deny("rotation revision anchor mismatch");
 const retired=new Set();let previous=GENESIS,last=null,signatures=0;
 for(let i=0;i<entries.length;i++){
  const e=snapshot(entries[i],["record","nextPins","previousSignatures","nextSignatures"]),r=snapshot(e.record,FIELDS),b=encode(r),next=roster(e.nextPins);
  if(r.registryId!==registryId||r.revision!==i+1||r.previousDigest!==previous||r.previousRosterDigest!==current.digest||r.nextRosterDigest!==next.digest)deny("rotation transition binding mismatch");
  for(const fp of next.fps)if(retired.has(fp))deny("retired rotation key reintroduced");
  verifyPair(e.previousSignatures,current.keys,b);
  verifyPair(e.nextSignatures,next.keys,b);
  for(const fp of current.fps)if(!next.fps.has(fp))retired.add(fp);
  signatures+=4;current=next;previous=hash(b);last=r;
 }
 if(previous!==expectedHeadDigest)deny("rotation head anchor mismatch");
 const local=auditCheckpoint(path,last.checkpointDigest);
 return Object.freeze({...local,verdict:"ANCHORED_REOPENING_WITNESS_ROTATION_HISTORY_ONLY",registryId,revision:last.revision,headDigest:previous,currentRosterDigest:current.digest,retiredKeysChecked:retired.size,transitionSignaturesChecked:signatures,retiredKeyNonReintroductionVerified:true,externalAnchorIndependentlyAuthenticated:false,databaseRollbackProtectionVerified:false,historicalStateTransitionsIndependentlyVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,GENESIS,payload,rosterDigest,audit};
