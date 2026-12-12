"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {fingerprint}=require("./v186-signer-succession-guard");
const {checkpointHash}=require("./v192-independent-checkpoint-witness");
const {publicationPayload,verifyCheckpointPublications,verifyRosterHistory}=
  require("./v193-historical-witness-publication");

const DOMAIN="PALACO-INDUSTRIE/v194/independent-transparency-receipt/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,fields){
  if(x===null||typeof x!=="object"||Array.isArray(x)||
    (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
    Object.keys(x).sort().join(",")!==fields.slice().sort().join(","))deny("invalid receipt evidence shape");
  for(const name of fields){
    const d=Object.getOwnPropertyDescriptor(x,name);
    if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("receipt accessor forbidden");
  }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function checkDigest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid receipt digest");}
function key(pem){
  if(typeof pem!=="string"||pem.length>2000)deny("invalid receiver public key");
  let result;try{result=createPublicKey(pem);}catch{deny("invalid receiver public key");}
  if(result.type!=="public"||result.asymmetricKeyType!=="ed25519"||
    result.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 receiver key required");
  return result;
}
function sig(value){
  if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid receiver signature");
  const b=Buffer.from(value,"base64");
  if(b.length!==64||b.toString("base64")!==value)deny("noncanonical receiver signature");
  return b;
}
function publicationDigest(publication,registryId){
  exact(publication,["epoch","rosterDigest","checkpoint","publisherSignatures"]);
  const cp=checkpointHash(publication.checkpoint);
  const bytes=publicationPayload(publication.epoch,cp,registryId,publication.rosterDigest);
  if(!Array.isArray(publication.publisherSignatures)||publication.publisherSignatures.length!==2){
    deny("two publisher signatures required");
  }
  const signatures=publication.publisherSignatures.map(s=>{
    exact(s,["witnessId","signature"]);
    if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid publisher");
    sig(s.signature);
    return [s.witnessId,s.signature];
  }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
  if(signatures[0][0]===signatures[1][0])deny("duplicate publisher");
  return hash(Buffer.from(JSON.stringify([DOMAIN,"PUBLICATION",bytes.toString("base64"),signatures]),"utf8"));
}
function receiptGenesis(registryId,receiverId){
  if(typeof registryId!=="string"||!ID.test(registryId)||
     typeof receiverId!=="string"||!ID.test(receiverId))deny("invalid receiver genesis");
  return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",registryId,receiverId]),"utf8"));
}
function receiptPayload(registryId,receiverId,sequence,publicationHash,previousDigest){
  if(typeof registryId!=="string"||!ID.test(registryId)||
     typeof receiverId!=="string"||!ID.test(receiverId)||
     !Number.isSafeInteger(sequence)||sequence<0)deny("invalid receipt identity or sequence");
  checkDigest(publicationHash);checkDigest(previousDigest);
  return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",registryId,receiverId,
    sequence,publicationHash,previousDigest]),"utf8");
}
function receiptHash(receipt){
  exact(receipt,["registryId","receiverId","sequence","publicationHash","previousDigest","signature"]);
  const bytes=receiptPayload(receipt.registryId,receipt.receiverId,
    receipt.sequence,receipt.publicationHash,receipt.previousDigest);
  sig(receipt.signature);
  return hash(Buffer.from(JSON.stringify([DOMAIN,"RECEIPT-HEAD",bytes.toString("base64"),
    receipt.signature]),"utf8"));
}
/**
 * Two independently pinned receivers must attest every historically verified
 * v193 publication. Each receiver has its own continuous receipt hash chain
 * and its own separately authenticated final head.
 */
function verifyTransparencyHandoff(bundle,history,registryId,initialPins,
  externalRosterTip,externalCheckpointTip,pinnedReceivers){
  exact(bundle,["publications","receiverLedgers"]);
  const published=verifyCheckpointPublications(bundle.publications,history,registryId,
    initialPins,externalRosterTip,externalCheckpointTip);
  const roster=verifyRosterHistory(history,registryId,initialPins,externalRosterTip);
  if(!Array.isArray(pinnedReceivers)||pinnedReceivers.length!==2||
     !Array.isArray(bundle.receiverLedgers)||bundle.receiverLedgers.length!==2){
    deny("two independent pinned receivers required");
  }
  const forbidden=new Set();
  for(const epoch of roster.epochs){
    for(const entry of epoch.pins){forbidden.add(fingerprint(entry.publicKeyPem));}
  }
  const receivers=new Map(),receiverKeys=new Set();
  for(const pin of pinnedReceivers){
    exact(pin,["id","publicKeyPem","trustedReceiptTip"]);
    if(typeof pin.id!=="string"||!ID.test(pin.id)||receivers.has(pin.id)){
      deny("duplicate receiver identity");
    }
    const pub=key(pin.publicKeyPem),fp=fingerprint(pin.publicKeyPem);
    if(receiverKeys.has(fp)||forbidden.has(fp))deny("receiver key not independent");
    checkDigest(pin.trustedReceiptTip);
    receiverKeys.add(fp);receivers.set(pin.id,{key:pub,tip:pin.trustedReceiptTip});
  }
  const pubs=bundle.publications.map(p=>({
    sequence:p.checkpoint.record.sequence,digest:publicationDigest(p,registryId)
  }));
  const seen=new Set(),results=[];
  for(const ledger of bundle.receiverLedgers){
    exact(ledger,["receiverId","receipts"]);
    if(typeof ledger.receiverId!=="string"||!receivers.has(ledger.receiverId)||
       seen.has(ledger.receiverId))deny("untrusted or duplicate receiver ledger");
    if(!Array.isArray(ledger.receipts)||ledger.receipts.length!==pubs.length){
      deny("missing or surplus signed publication receipts");
    }
    seen.add(ledger.receiverId);
    let previous=receiptGenesis(registryId,ledger.receiverId);
    for(let i=0;i<pubs.length;i++){
      const receipt=ledger.receipts[i];
      exact(receipt,["registryId","receiverId","sequence","publicationHash","previousDigest","signature"]);
      if(receipt.registryId!==registryId||receipt.receiverId!==ledger.receiverId||
         receipt.sequence!==pubs[i].sequence||receipt.publicationHash!==pubs[i].digest||
         receipt.previousDigest!==previous){
        deny("receipt replay, gap, fork or mismatched publication");
      }
      const bytes=receiptPayload(registryId,ledger.receiverId,receipt.sequence,
        receipt.publicationHash,receipt.previousDigest);
      if(!verify(null,bytes,receivers.get(ledger.receiverId).key,sig(receipt.signature))){
        deny("receiver signature mismatch");
      }
      previous=receiptHash(receipt);
    }
    if(previous!==receivers.get(ledger.receiverId).tip){
      deny("independent receipt terminal anchor mismatch");
    }
    results.push(Object.freeze({id:ledger.receiverId,tip:previous}));
  }
  if(seen.size!==receivers.size)deny("missing independent receiver");
  return Object.freeze({verdict:"INDEPENDENT_TRANSPARENCY_RECEIPTS_ONLY",
    publicationsChecked:pubs.length,receiptsChecked:pubs.length*2,
    receiverHeads:Object.freeze(results.sort((a,b)=>a.id.localeCompare(b.id,"en")))});
}
module.exports={DOMAIN,publicationDigest,receiptGenesis,receiptPayload,receiptHash,
  verifyTransparencyHandoff};
