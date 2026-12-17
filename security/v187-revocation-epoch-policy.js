"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {fingerprint,verifySuccession}=require("./v186-signer-succession-guard");
const {verifySignedHistory}=require("./v185-signed-history-verifier");

const DOMAIN="PALACO-INDUSTRIE/v187/revocation-epoch-attestation/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,fields){
  if(!x||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid evidence shape");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("accessor evidence forbidden");
  }
}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid witness or signer key");
  let result;
  try {result=createPublicKey(pem);}catch{deny("invalid witness or signer key");}
  if(result.type!=="public"||result.asymmetricKeyType!=="ed25519")deny("Ed25519 public key required");
  if(result.export({format:"pem",type:"spki"}).toString()!==pem)deny("noncanonical public key");
  return result;
}
function sig(s){
  if(typeof s!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s))deny("invalid signature encoding");
  const b=Buffer.from(s,"base64");
  if(b.length!==64||b.toString("base64")!==s)deny("invalid signature encoding");
  return b;
}
function hash(items){return createHash("sha256").update(JSON.stringify(items)).digest("hex");}
function eventPayload(epoch,kind,signerId,historyDigest,previousDigest){
  if(!Number.isSafeInteger(epoch)||epoch<1||
    !["attest","revoke"].includes(kind)||typeof signerId!=="string"||!ID.test(signerId)||
    typeof historyDigest!=="string"||!HEX.test(historyDigest)||
    typeof previousDigest!=="string"||!HEX.test(previousDigest))deny("invalid witness event");
  if(kind==="revoke"&&historyDigest!=="0".repeat(64))deny("revocation must not bind history");
  return Buffer.from(JSON.stringify([DOMAIN,epoch,kind,signerId,historyDigest,previousDigest]),"utf8");
}
function genesisDigest(rootFingerprint,rootId,witnessFingerprint){
  return hash([DOMAIN,"GENESIS",rootFingerprint,rootId,witnessFingerprint]);
}
function buildSignerKeys(register){
  const map=new Map([[register.initialId,register.initialPublicKeyPem]]);
  for(const t of register.transitions){
    map.set(t.to,t.toPublicKeyPem);
  }
  return map;
}
/**
 * Evidence epochs are ordered logical counters, not wall-clock timestamps.
 * External trusted root, succession tip, witness key and witness tip are required.
 * A witness signature is NOT itself an independent time authority.
 */
function verifyEpochPolicy(policy,register,trustedRoot,trustedSuccessionTip,
                           trustedWitnessPem,trustedWitnessTip){
  exact(policy,["domain","witnessPublicKeyPem","events"]);
  if(policy.domain!==DOMAIN)deny("epoch domain mismatch");
  const succession=verifySuccession(register,trustedRoot,trustedSuccessionTip);
  const witness=key(trustedWitnessPem);
  if(policy.witnessPublicKeyPem!==trustedWitnessPem)deny("witness substitution");
  const fp=fingerprint(trustedWitnessPem);
  if(typeof trustedWitnessTip!=="string"||!HEX.test(trustedWitnessTip))deny("authenticated witness end anchor required");
  if(!Array.isArray(policy.events)||policy.events.length>10000)deny("invalid witness events");
  const keys=buildSignerKeys(register),revoked=new Set(),attestations=new Map();
  let tip=genesisDigest(trustedRoot.initialFingerprint,trustedRoot.initialId,fp);
  for(let i=0;i<policy.events.length;i++){
    const e=policy.events[i];
    exact(e,["epoch","kind","signerId","historyDigest","previousDigest","signature"]);
    if(e.epoch!==i+1||e.previousDigest!==tip)deny("witness epoch gap, rollback or fork");
    if(!keys.has(e.signerId))deny("unknown signer");
    const payload=eventPayload(e.epoch,e.kind,e.signerId,e.historyDigest,e.previousDigest);
    if(!verify(null,payload,witness,sig(e.signature)))deny("witness signature mismatch");
    if(e.kind==="revoke"){
      if(revoked.has(e.signerId))deny("duplicate revocation");
      revoked.add(e.signerId);
    }else{
      if(revoked.has(e.signerId))deny("attestation after revocation");
      const entry=e.signerId+":"+e.historyDigest;
      if(attestations.has(entry))deny("duplicate historical attestation");
      attestations.set(entry,Object.freeze({epoch:e.epoch,signerId:e.signerId,
        historyDigest:e.historyDigest}));
    }
    tip=hash([DOMAIN,"EVENT",tip,payload.toString("base64"),e.signature]);
  }
  if(tip!==trustedWitnessTip)deny("witness register rollback or end anchor mismatch");
  return Object.freeze({verdict:"EPOCH_POLICY_ONLY",eventsChecked:policy.events.length,
    revokedIds:Object.freeze([...revoked]),attestations,signerKeys:keys,
    witnessDigest:tip,successionDigest:succession.registerDigest});
}
function verifyHistoricalAttestation(filename,envelope,signerId,policy,register,
  trustedRoot,trustedSuccessionTip,trustedWitnessPem,trustedWitnessTip){
  const status=verifyEpochPolicy(policy,register,trustedRoot,trustedSuccessionTip,
    trustedWitnessPem,trustedWitnessTip);
  if(typeof signerId!=="string"||!ID.test(signerId))deny("invalid signer ID");
  if(!status.signerKeys.has(signerId))deny("unknown historical signer");
  const signed=verifySignedHistory(filename,envelope,key(status.signerKeys.get(signerId)));
  const entry=status.attestations.get(signerId+":"+signed.digest);
  if(!entry)deny("historical attestation not witnessed");
  return Object.freeze({verdict:"WITNESSED_HISTORICAL_MATCH_ONLY",
    signerId,attestationEpoch:entry.epoch,historyDigest:signed.digest,
    receiptsChecked:signed.receiptsChecked,witnessDigest:status.witnessDigest});
}
module.exports={DOMAIN,eventPayload,genesisDigest,verifyEpochPolicy,verifyHistoricalAttestation};
