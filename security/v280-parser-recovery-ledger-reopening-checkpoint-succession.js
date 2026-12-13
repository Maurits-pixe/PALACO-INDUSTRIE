"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {audit: auditCheckpoint}=require("./v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-recovery-ledger-reopening-checkpoint-succession/1";
// Reopening history uses its own cryptographic domain, distinct from recovery and execution history.
const FIELDS=Object.freeze(["registryId","revision","previousDigest","checkpointDigest","witnessRosterDigest"]);
const hash=x=>createHash("sha256").update(x).digest("hex");
const GENESIS=hash(JSON.stringify([DOMAIN,"GENESIS"]));
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid succession digest");return x;}
function revision(x){if(!Number.isSafeInteger(x)||x<1)deny("invalid checkpoint revision");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid succession record");
 const out={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d))deny("invalid succession record");out[k]=d.value;}
 return Object.freeze(out);
}
function array(x,min,max){
 if(!Array.isArray(x))deny("invalid succession array");
 const n=Object.getOwnPropertyDescriptor(x,"length")?.value;
 if(!Number.isInteger(n)||n<min||n>max)deny("invalid succession array budget");
 const rows=[];
 for(let i=0;i<n;i++){const d=Object.getOwnPropertyDescriptor(x,String(i));if(!d||!d.enumerable||!("value" in d))deny("invalid succession array position");rows.push(d.value);}
 return Object.freeze(rows);
}
function roster(pins){
 const keys=new Map(),fingerprints=new Set(),rows=[];
 for(const raw of array(pins,2,2)){
  const p=snapshot(raw,["id","publicKeyPem"]);
  if(typeof p.id!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(p.id)||keys.has(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>4096)deny("invalid succession witness");
  const key=createPublicKey(p.publicKeyPem);
  if(key.asymmetricKeyType!=="ed25519")deny("invalid succession witness key type");
  const fp=hash(key.export({type:"spki",format:"der"}));
  if(fingerprints.has(fp))deny("duplicate succession witness key");
  fingerprints.add(fp);keys.set(p.id,key);rows.push([p.id,fp]);
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:1);
 return {digest:hash(JSON.stringify([DOMAIN,"ROSTER",rows])),keys};
}
function encode(r){return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",hex(r.registryId),revision(r.revision),hex(r.previousDigest),hex(r.checkpointDigest),hex(r.witnessRosterDigest)]));}
function payload(record){return encode(snapshot(record,FIELDS));}
function rosterDigest(pins){return roster(pins).digest;}
function verifyPair(input,keys,bytes){
 const seen=new Set();
 for(const raw of array(input,2,2)){
  const s=snapshot(raw,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!keys.has(s.witnessId)||seen.has(s.witnessId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid succession signature");
  const sig=Buffer.from(s.signature,"base64");
  if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,bytes,keys.get(s.witnessId),sig))deny("succession signature mismatch");
  seen.add(s.witnessId);
 }
}
// Exact external head anchor required. Fixed witness roster; rotation is not supported.
// Signed history proves claims and exact local state, not the legitimacy of each database mutation.
function audit(path,registryId,pins,expectedRosterDigest,history,expectedRevision,expectedHeadDigest){
 hex(registryId);revision(expectedRevision);hex(expectedHeadDigest);
 const witnesses=roster(pins);
 if(witnesses.digest!==hex(expectedRosterDigest))deny("succession roster anchor mismatch");
 const entries=array(history,1,4096);
 if(entries.length!==expectedRevision)deny("succession revision anchor mismatch");
 let previous=GENESIS,last=null;
 for(let i=0;i<entries.length;i++){
  const entry=snapshot(entries[i],["record","signatures"]),r=snapshot(entry.record,FIELDS),b=encode(r);
  if(r.registryId!==registryId||r.revision!==i+1||r.previousDigest!==previous||r.witnessRosterDigest!==witnesses.digest)deny("checkpoint succession binding mismatch");
  verifyPair(entry.signatures,witnesses.keys,b);
  previous=hash(b);last=r;
 }
 if(previous!==expectedHeadDigest)deny("succession head anchor mismatch");
 const local=auditCheckpoint(path,last.checkpointDigest);
 return Object.freeze({...local,verdict:"ANCHORED_SIGNED_REOPENING_CHECKPOINT_HISTORY_ONLY",registryId,revision:last.revision,headDigest:previous,witnessRosterDigest:witnesses.digest,checkpointSignaturesChecked:2*entries.length,exactHistoricalHeadMatch:true,externalAnchorIndependentlyAuthenticated:false,databaseRollbackProtectionVerified:false,historicalStateTransitionsIndependentlyVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,GENESIS,payload,rosterDigest,audit};
