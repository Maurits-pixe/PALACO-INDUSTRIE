"use strict";
// PALACO INDUSTRIE v201: independently attested v200 nonce snapshot succession.
// Local evidence-only verification. No authority to issue credentials.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {DurableNonceRegistry}=require("./v200-durable-recipient-nonce");
const DOMAIN="PALACO-INDUSTRIE/v201/recipient-nonce-snapshot-succession/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function object(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid SHA-256 digest");return x;}
function integer(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid nonnegative sequence");return x;}
function sha(value){return createHash("sha256").update(JSON.stringify(value)).digest("hex");}
function genesis(registerId){return sha([DOMAIN,"GENESIS",id(registerId)]);}
function attestationBytes(entry){
 if(!object(entry)||entry.domain!==DOMAIN)deny("invalid snapshot attestation domain");
 if(integer(entry.sequence)<1)deny("invalid snapshot sequence zero");
 return Buffer.from(JSON.stringify([DOMAIN,"ATTESTATION",id(entry.registerId),
   entry.sequence,digest(entry.previous),digest(entry.snapshot),id(entry.eventId)]),"utf8");
}
function linkedDigest(entry){
 return sha([DOMAIN,"LINK",attestationBytes(entry).toString("base64"),
   entry.signatures.map(s=>[s.witnessId,s.signature]).sort((a,b)=>a[0].localeCompare(b[0],"en"))]);
}
function witnessKeys(trust){
 if(!object(trust)||!Array.isArray(trust.witnesses)||
    trust.witnesses.length<2||trust.witnesses.length>32)deny("invalid independent witness policy");
 const map=new Map(),fingerprints=new Set();
 for(const w of trust.witnesses){
  if(!object(w)||typeof w.publicKeyPem!=="string"||w.publicKeyPem.length>4096)
    deny("malformed witness record");
  const witness=id(w.id);
  if(map.has(witness))deny("duplicate witness identity");
  let key;
  try{key=createPublicKey(w.publicKeyPem);}catch{deny("malformed witness public key");}
  if(key.asymmetricKeyType!=="ed25519")deny("wrong witness algorithm");
  const fingerprint=createHash("sha256").update(key.export({format:"der",type:"spki"})).digest("hex");
  if(fingerprints.has(fingerprint))deny("duplicate public key under multiple witnesses");
  fingerprints.add(fingerprint);map.set(witness,key);
 }
 return map;
}
function verifySnapshotHistory(history,trust,pin){
 if(!object(history)||history.domain!==DOMAIN||!Array.isArray(history.entries)||
    history.entries.length>10000||!object(pin)||!object(pin.latest))
   deny("invalid snapshot history or external pins");
 const registerId=id(history.registerId);
 if(registerId!==id(pin.registerId))deny("register pin identity mismatch");
 const trustedGenesis=genesis(registerId);
 if(digest(pin.genesisDigest)!==trustedGenesis)deny("external genesis mismatch");
 const keys=witnessKeys(trust);
 let previous=trustedGenesis;
 const events=new Set(),snapshots=[];
 for(let i=0;i<history.entries.length;i++){
  const entry=history.entries[i],bytes=attestationBytes(entry);
  if(entry.registerId!==registerId||entry.sequence!==i+1||
     entry.previous!==previous)deny("snapshot succession gap, rollback or fork");
  if(events.has(entry.eventId))deny("snapshot event replay");
  events.add(entry.eventId);
  if(!Array.isArray(entry.signatures)||entry.signatures.length<2||
     entry.signatures.length>keys.size)deny("two independent snapshot signatures required");
  const seen=new Set();
  for(const record of entry.signatures){
   if(!object(record))deny("invalid witness receipt");
   const witness=id(record.witnessId),key=keys.get(witness);
   if(seen.has(witness))deny("duplicate snapshot signer");
   seen.add(witness);
   if(!key)deny("untrusted snapshot signer");
   if(typeof record.signature!=="string"||
      !/^[A-Za-z0-9+/]{86}==$/.test(record.signature))deny("invalid snapshot signature encoding");
   const signature=Buffer.from(record.signature,"base64");
   if(signature.length!==64||signature.toString("base64")!==record.signature||
      !verify(null,bytes,key,signature))deny("snapshot signature mismatch");
  }
  previous=linkedDigest(entry);
  snapshots.push(entry.snapshot);
 }
 if(integer(pin.latest.sequence)!==history.entries.length||
    digest(pin.latest.digest)!==previous)deny("external latest snapshot anchor mismatch");
 return Object.freeze({verdict:"INDEPENDENT_NONCE_SNAPSHOT_HISTORY_ONLY",
   registerId,sequence:history.entries.length,digest:previous,
   latestSnapshot:snapshots.at(-1)??null,authorization:"DENY"});
}
function auditLatestNonceSnapshot(registry,history,trust,pin){
 if(!(registry instanceof DurableNonceRegistry))deny("invalid nonce register");
 const result=verifySnapshotHistory(history,trust,pin);
 if(result.latestSnapshot===null)deny("no independently attested nonce snapshot");
 registry.audit(result.latestSnapshot);
 return Object.freeze({verdict:"INDEPENDENT_NONCE_SNAPSHOT_AUDIT_ONLY",
   sequence:result.sequence,snapshot:result.latestSnapshot,authorization:"DENY"});
}
module.exports={DOMAIN,genesis,attestationBytes,linkedDigest,
 verifySnapshotHistory,auditLatestNonceSnapshot};
