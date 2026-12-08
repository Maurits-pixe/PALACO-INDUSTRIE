"use strict";
// v197: offline witness receipt continuity; evidence only, never live gossip.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {verifyReport}=require("./v196-independent-publication");
const DOMAIN="PALACO-INDUSTRIE/v197/witness-observation-chain/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function obj(v){return v!==null&&typeof v==="object"&&!Array.isArray(v);}
function id(v){if(typeof v!=="string"||!ID.test(v))deny("invalid identity");return v;}
function hash(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid digest");return v;}
function integer(v){if(!Number.isSafeInteger(v)||v<0)deny("invalid sequence");return v;}
function sha(value){return createHash("sha256").update(JSON.stringify(value)).digest("hex");}
function genesis(registryId,witnessId){return sha([DOMAIN,"GENESIS",id(registryId),id(witnessId)]);}
function observationPayload(entry){
 if(!obj(entry)||entry.domain!==DOMAIN)deny("invalid observation domain");
 const {registryId,witnessId,sequence,previousDigest,report}=entry;
 if(!obj(report))deny("missing publication report");
 const n=integer(sequence);if(n<1)deny("invalid sequence zero");
 return Buffer.from(JSON.stringify([DOMAIN,"OBSERVATION",id(registryId),id(witnessId),
  n,hash(previousDigest),id(report.registryId),integer(report.epoch),
  hash(report.policyHead),id(report.publicationId)]),"utf8");
}
function receiptDigest(entry){
 const bytes=observationPayload(entry);
 return sha([DOMAIN,"RECEIPT",bytes.toString("base64"),entry.signature]);
}
function verifyHistory(history,trust,pin){
 if(!obj(history)||history.domain!==DOMAIN||!Array.isArray(history.entries)||
    history.entries.length>10000||!obj(pin))deny("invalid witness history");
 const registryId=id(history.registryId),witnessId=id(history.witnessId);
 if(registryId!==trust.registryId||registryId!==pin.registryId||
    witnessId!==pin.witnessId)deny("witness registry or identity mismatch");
 const witness=trust.witnesses?.find(w=>w.id===witnessId);
 if(!witness||trust.witnesses.filter(w=>w.id===witnessId).length!==1)
   deny("untrusted witness identity");
 let key;
 try{key=createPublicKey(witness.publicKeyPem);}catch{deny("invalid witness key");}
 if(key.asymmetricKeyType!=="ed25519")deny("invalid witness algorithm");
 const start=genesis(registryId,witnessId);
 if(hash(pin.genesisDigest)!==start)deny("external witness genesis mismatch");
 let previous=start;
 const records=[];
 for(let i=0;i<history.entries.length;i++){
   const entry=history.entries[i],bytes=observationPayload(entry);
   if(entry.registryId!==registryId||entry.witnessId!==witnessId||
      entry.sequence!==i+1||entry.previousDigest!==previous)
     deny("witness receipt chain gap or fork");
   const published=verifyReport(entry.report,trust);
   if(published.registryId!==registryId||!entry.report.receipts.some(r=>r.witnessId===witnessId))
     deny("witness did not attest publication");
   if(typeof entry.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(entry.signature))
     deny("invalid history signature encoding");
   const signature=Buffer.from(entry.signature,"base64");
   if(signature.length!==64||signature.toString("base64")!==entry.signature||
      !verify(null,bytes,key,signature))deny("invalid witness history signature");
   previous=receiptDigest(entry);
   records.push(Object.freeze({sequence:i+1,digest:previous,epoch:published.epoch,
     policyHead:published.digest}));
 }
 if(!obj(pin.latest)||integer(pin.latest.sequence)!==records.length||
    hash(pin.latest.digest)!==previous)deny("external witness head mismatch");
 return Object.freeze({verdict:"SIGNED_WITNESS_HISTORY_EVIDENCE_ONLY",
   witnessId,registryId,sequence:records.length,digest:previous,records,
   authorization:"DENY"});
}
function compareHistories(left,right,trust,leftPin,rightPin){
 const a=verifyHistory(left,trust,leftPin),b=verifyHistory(right,trust,rightPin);
 if(a.registryId!==b.registryId)deny("unrelated registries");
 // Separate histories may have different lengths; do not assume freshness.
 const seen=new Map();
 for(const h of [a,b])for(const entry of h.records){
   const existing=seen.get(entry.epoch);
   if(existing!==undefined&&existing!==entry.policyHead)
     deny("SIGNED_PUBLICATION_SPLIT_VIEW");
   seen.set(entry.epoch,entry.policyHead);
 }
 if(a.witnessId===b.witnessId){
   const common=Math.min(a.records.length,b.records.length);
   for(let i=0;i<common;i++)
     if(a.records[i].digest!==b.records[i].digest)
       deny("SIGNED_WITNESS_HISTORY_FORK");
 }
 return Object.freeze({verdict:a.sequence===b.sequence&&a.digest===b.digest&&
   a.witnessId===b.witnessId?"IDENTICAL_SIGNED_WITNESS_HISTORIES_ONLY":
   "COMPARED_WITNESS_HISTORIES_NO_FRESHNESS_CLAIM",
   leftSequence:a.sequence,rightSequence:b.sequence,
   comparedEpochs:seen.size,authorization:"DENY"});
}
module.exports={DOMAIN,genesis,observationPayload,receiptDigest,verifyHistory,compareHistories};
