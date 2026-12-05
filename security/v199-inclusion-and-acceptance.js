"use strict";
// PALACO INDUSTRIE v199 — full-chain inclusion & recipient acceptance evidence.
// An external trusted registry head and recipient public key are mandatory inputs.
// NO authorization, PP issuance, deployment, or live recipient identity service.
const {createHash,createPublicKey,verify}=require("node:crypto");
const {genesis,step,verifyHandoff,DurableConflictRegister}=require("./v198-durable-conflict-handoff");
const DOMAIN="PALACO-INDUSTRIE/v199/full-chain-inclusion-and-recipient-acceptance/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function integer(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function obj(x){return x!==null&&typeof x==="object"&&!Array.isArray(x);}
function sha(input){return createHash("sha256").update(input).digest("hex");}
function exportInclusionProof(registry,sequence,recipientId,authenticatedHead){
 if(!(registry instanceof DurableConflictRegister))deny("invalid source register");
 id(recipientId);digest(authenticatedHead);integer(sequence);
 // Authenticate the full v198 history before exporting. Snapshot the chain after
 // that audit and reject a head that changed since the audit.
 registry.audit(authenticatedHead);
 registry.db.exec("BEGIN");
 try{
   const h=registry.head();
   if(!h||h.digest!==authenticatedHead)deny("source head changed before snapshot");
   const rows=registry.db.prepare("SELECT sequence,incident_id,evidence_digest,digest FROM v198_conflicts ORDER BY sequence").all();
   if(rows.length!==h.sequence||rows.length>10000)deny("unbounded or incomplete source chain");
   const selected=registry.db.prepare("SELECT * FROM v198_conflicts WHERE sequence=?").get(sequence);
   if(!selected)deny("inclusion row absent");
   const handoff={domain:"PALACO-INDUSTRIE/v198/durable-conflict-handoff/1",
     registryId:registry.registerId,recipientId,registryHead:authenticatedHead,sequence,
     incidentId:selected.incident_id,evidenceDigest:selected.evidence_digest,
     evidenceJson:selected.evidence_json,authorization:"DENY"};
   const proof={domain:DOMAIN,registryId:registry.registerId,recipientId,
     registryHead:authenticatedHead,sequence,rows:rows.map(r=>({
       sequence:r.sequence,incidentId:r.incident_id,evidenceDigest:r.evidence_digest,
       digest:r.digest})),handoff};
   registry.db.exec("COMMIT");
   return proof;
 }catch(e){registry.db.exec("ROLLBACK");throw e;}
}
function verifyInclusionProof(proof,trust,expected){
 if(!obj(proof)||proof.domain!==DOMAIN||!obj(expected))deny("invalid inclusion package");
 const registryId=id(expected.registryId),recipientId=id(expected.recipientId);
 const head=digest(expected.authenticatedHead);
 if(proof.registryId!==registryId||proof.recipientId!==recipientId||proof.registryHead!==head)
   deny("inclusion identity or external anchor mismatch");
 if(!Array.isArray(proof.rows)||proof.rows.length<1||proof.rows.length>10000)
   deny("inclusion sequence proof missing or oversized");
 integer(proof.sequence);
 if(proof.sequence<1||proof.sequence>proof.rows.length)deny("selected row outside chain");
 const checked=verifyHandoff(proof.handoff,trust,{registryId,recipientId,authenticatedHead:head});
 if(proof.handoff.sequence!==proof.sequence)deny("selected handoff sequence mismatch");
 let previous=genesis(registryId);
 for(let i=0;i<proof.rows.length;i++){
   const row=proof.rows[i];
   if(!obj(row)||row.sequence!==i+1)deny("inclusion chain gap");
   const incidentId=digest(row.incidentId),evidenceDigest=digest(row.evidenceDigest),
      rowHash=digest(row.digest);
   if(step(i+1,previous,evidenceDigest,incidentId)!==rowHash)
     deny("inclusion hash chain mismatch");
   if(i+1===proof.sequence&&(incidentId!==checked.incidentId||
      evidenceDigest!==proof.handoff.evidenceDigest))
     deny("selected conflict does not belong to authenticated chain");
   previous=rowHash;
 }
 if(previous!==head)deny("inclusion terminal head mismatch");
 return Object.freeze({verdict:"FULL_CHAIN_INCLUSION_EVIDENCE_ONLY",
   registryId,recipientId,incidentId:checked.incidentId,
   sequence:proof.sequence,totalRows:proof.rows.length,
   digest:head,authorization:"DENY"});
}
function acceptancePayload(proof,recipientId,nonce){
 if(!obj(proof)||proof.domain!==DOMAIN)deny("invalid acceptance proof domain");
 return Buffer.from(JSON.stringify([DOMAIN,"ACCEPTANCE",id(recipientId),
   id(nonce),sha(JSON.stringify(proof))]),"utf8");
}
function verifyRecipientAcceptance(proof,receipt,recipientPublicKeyPem,trust,expected){
 const included=verifyInclusionProof(proof,trust,expected);
 if(!obj(receipt)||receipt.domain!==DOMAIN||receipt.recipientId!==included.recipientId)
   deny("acceptance identity or domain mismatch");
 if(id(receipt.nonce)!==id(expected.nonce))deny("acceptance challenge mismatch");
 if(typeof recipientPublicKeyPem!=="string"||recipientPublicKeyPem.length>4096)
   deny("missing external recipient trust key");
 let key;
 try{key=createPublicKey(recipientPublicKeyPem);}catch{deny("malformed recipient trust key");}
 if(key.asymmetricKeyType!=="ed25519")deny("recipient key algorithm mismatch");
 if(typeof receipt.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(receipt.signature))
   deny("invalid acceptance signature encoding");
 const sig=Buffer.from(receipt.signature,"base64");
 if(sig.length!==64||sig.toString("base64")!==receipt.signature||
   !verify(null,acceptancePayload(proof,receipt.recipientId,receipt.nonce),key,sig))
   deny("recipient acceptance signature mismatch");
 return Object.freeze({verdict:"SIGNED_RECIPIENT_ACCEPTANCE_EVIDENCE_ONLY",
   recipientId:included.recipientId,incidentId:included.incidentId,
   sequence:included.sequence,nonce:receipt.nonce,authorization:"DENY"});
}
module.exports={DOMAIN,exportInclusionProof,verifyInclusionProof,acceptancePayload,verifyRecipientAcceptance};
