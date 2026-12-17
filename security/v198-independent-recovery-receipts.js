"use strict";

const {createHash,createPublicKey,verify}=require("node:crypto");
const {fingerprint}=require("./v186-signer-succession-guard");
const {checkpointDigest}=require("./v196-archive-checkpoint-recovery");
const {verifyRoster,verifyRecoveryPublications,publicationPayload}=
 require("./v197-historical-recovery-publication");

const DOMAIN="PALACO-INDUSTRIE/v198/independent-recovery-publication-receipts/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovery receipt evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("recovery receipt accessor forbidden");
 }
}
function hash(content){return createHash("sha256").update(content).digest("hex");}
function checkDigest(value){if(typeof value!=="string"||!HEX.test(value))deny("invalid recovery receipt digest");}
function key(pem){
 if(typeof pem!=="string"||pem.length>2000)deny("invalid recovery recipient key");
 let k;try{k=createPublicKey(pem);}catch{deny("invalid recovery recipient key");}
 if(k.type!=="public"||k.asymmetricKeyType!=="ed25519"||
  k.export({type:"spki",format:"pem"}).toString()!==pem)deny("canonical Ed25519 recipient key required");
 return k;
}
function sig(value){
 if(typeof value!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(value))deny("invalid recipient signature");
 const b=Buffer.from(value,"base64");
 if(b.length!==64||b.toString("base64")!==value)deny("noncanonical recipient signature");
 return b;
}
function publicationDigest(publication,archiveId){
 exact(publication,["rosterEpoch","rosterDigest","checkpoint","publisherSignatures"]);
 const cpDigest=checkpointDigest(publication.checkpoint);
 const body=publicationPayload(archiveId,publication.rosterEpoch,cpDigest,publication.rosterDigest);
 if(!Array.isArray(publication.publisherSignatures)||publication.publisherSignatures.length!==2){
  deny("two recovery publication signers required");
 }
 const signs=publication.publisherSignatures.map(s=>{
  exact(s,["witnessId","signature"]);
  if(typeof s.witnessId!=="string"||!ID.test(s.witnessId))deny("invalid publication witness");
  sig(s.signature);
  return [s.witnessId,s.signature];
 }).sort((a,b)=>a[0].localeCompare(b[0],"en"));
 if(signs[0][0]===signs[1][0])deny("duplicate publication witness");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"PUBLICATION",body.toString("base64"),signs]),"utf8"));
}
function receiptGenesis(archiveId,recipientId){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  typeof recipientId!=="string"||!ID.test(recipientId))deny("invalid recipient genesis");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId,recipientId]),"utf8"));
}
function receiptPayload(archiveId,recipientId,sequence,pubDigest,previousDigest){
 if(typeof archiveId!=="string"||!ID.test(archiveId)||
  typeof recipientId!=="string"||!ID.test(recipientId)||
  !Number.isSafeInteger(sequence)||sequence<0)deny("invalid recipient receipt identity");
 checkDigest(pubDigest);checkDigest(previousDigest);
 return Buffer.from(JSON.stringify([DOMAIN,"RECEIPT",archiveId,recipientId,
  sequence,pubDigest,previousDigest]),"utf8");
}
function receiptDigest(receipt){
 exact(receipt,["archiveId","recipientId","sequence","publicationDigest","previousDigest","signature"]);
 const body=receiptPayload(receipt.archiveId,receipt.recipientId,receipt.sequence,
  receipt.publicationDigest,receipt.previousDigest);
 sig(receipt.signature);
 return hash(Buffer.from(JSON.stringify([DOMAIN,"RECEIPT-HEAD",body.toString("base64"),
  receipt.signature]),"utf8"));
}
/**
 * Verify that two externally pinned, independent Ed25519 recipients signed
 * every fully verified historical v197 recovery publication, in exact order.
 * This only verifies supplied evidence, never actual remote delivery.
 */
function verifyRecoveryReceipts(bundle,history,archiveId,initialPins,
 externalRosterTip,externalCheckpointTip,pinnedRecipients){
 exact(bundle,["publications","recipientLedgers"]);
 const published=verifyRecoveryPublications(bundle.publications,history,archiveId,
  initialPins,externalRosterTip,externalCheckpointTip);
 const roster=verifyRoster(history,archiveId,initialPins,externalRosterTip);
 if(!Array.isArray(pinnedRecipients)||pinnedRecipients.length!==2||
  !Array.isArray(bundle.recipientLedgers)||bundle.recipientLedgers.length!==2){
  deny("two independently pinned recipients required");
 }
 const forbidden=new Set();
 for(const epoch of roster.epochs){
  for(const entry of epoch.pins){forbidden.add(fingerprint(entry.publicKeyPem));}
 }
 const recipients=new Map(),recipientKeys=new Set();
 for(const pin of pinnedRecipients){
  exact(pin,["id","publicKeyPem","trustedReceiptTip"]);
  if(typeof pin.id!=="string"||!ID.test(pin.id)||recipients.has(pin.id)){
   deny("invalid or duplicate recovery recipient");
  }
  const parsed=key(pin.publicKeyPem),fp=fingerprint(pin.publicKeyPem);
  if(recipientKeys.has(fp)||forbidden.has(fp))deny("recovery recipient key not independent");
  checkDigest(pin.trustedReceiptTip);
  recipients.set(pin.id,{key:parsed,tip:pin.trustedReceiptTip});
  recipientKeys.add(fp);
 }
 const publications=bundle.publications.map(p=>({
  sequence:p.checkpoint.record.sequence,digest:publicationDigest(p,archiveId)
 }));
 const ids=new Set(),results=[];
 for(const ledger of bundle.recipientLedgers){
  exact(ledger,["recipientId","receipts"]);
  if(typeof ledger.recipientId!=="string"||!recipients.has(ledger.recipientId)||
    ids.has(ledger.recipientId))deny("untrusted or duplicate recipient ledger");
  if(!Array.isArray(ledger.receipts)||ledger.receipts.length!==publications.length){
   deny("missing or surplus signed recovery receipts");
  }
  ids.add(ledger.recipientId);
  let previous=receiptGenesis(archiveId,ledger.recipientId);
  for(let i=0;i<publications.length;i++){
   const r=ledger.receipts[i];
   exact(r,["archiveId","recipientId","sequence","publicationDigest","previousDigest","signature"]);
   if(r.archiveId!==archiveId||r.recipientId!==ledger.recipientId||
    r.sequence!==publications[i].sequence||
    r.publicationDigest!==publications[i].digest||r.previousDigest!==previous){
    deny("recovery receipt replay, fork or mismatched publication");
   }
   const bytes=receiptPayload(archiveId,ledger.recipientId,r.sequence,r.publicationDigest,r.previousDigest);
   if(!verify(null,bytes,recipients.get(ledger.recipientId).key,sig(r.signature))){
    deny("recipient signature mismatch");
   }
   previous=receiptDigest(r);
  }
  if(previous!==recipients.get(ledger.recipientId).tip){
   deny("independent recipient end anchor mismatch");
  }
  results.push(Object.freeze({id:ledger.recipientId,tip:previous}));
 }
 if(ids.size!==recipients.size)deny("missing independent recovery recipient");
 return Object.freeze({verdict:"INDEPENDENT_RECOVERY_RECEIPTS_ONLY",
  publicationsChecked:published.publicationsChecked,
  receiptsChecked:published.publicationsChecked*2,
  recipientHeads:Object.freeze(results.sort((a,b)=>a.id.localeCompare(b.id,"en")))});
}
/** Compare two separately authenticated publication and receipt histories. */
function detectRecoveryReceiptSplitView(left,right,history,archiveId,initialPins,
 externalRosterTip,leftCheckpointTip,rightCheckpointTip,leftPins,rightPins){
 verifyRecoveryReceipts(left,history,archiveId,initialPins,externalRosterTip,leftCheckpointTip,leftPins);
 verifyRecoveryReceipts(right,history,archiveId,initialPins,externalRosterTip,rightCheckpointTip,rightPins);
 const known=new Map(left.publications.map(p=>[p.checkpoint.record.sequence,
  p.checkpoint.record.archiveDigest]));
 let divergentSequence=null;
 for(const p of right.publications){
  const sequence=p.checkpoint.record.sequence;
  if(known.has(sequence)&&known.get(sequence)!==p.checkpoint.record.archiveDigest){
   divergentSequence=sequence;break;
  }
 }
 return Object.freeze({verdict:divergentSequence===null?
  "NO_RECOVERY_RECEIPT_CONFLICT_ONLY":"RECOVERY_RECEIPT_SPLIT_VIEW_DETECTED",
  divergentSequence});
}
module.exports={DOMAIN,publicationDigest,receiptGenesis,receiptPayload,receiptDigest,
 verifyRecoveryReceipts,detectRecoveryReceiptSplitView};
