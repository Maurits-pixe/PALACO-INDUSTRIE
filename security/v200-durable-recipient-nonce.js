"use strict";
// v200: durable, fail-closed, one-time recipient challenge consumption.
// Never authorizes issuance, deployment, or a P.P. identity.
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey}=require("node:crypto");
const {canonicalFile}=require("./v192-path-guard");
const {verifyInclusionProof,verifyRecipientAcceptance}=require("./v199-inclusion-and-acceptance");
const DOMAIN="PALACO-INDUSTRIE/v200/durable-recipient-nonce/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function sha(value){return createHash("sha256").update(value).digest("hex");}
function encoded(obj){
 const s=JSON.stringify(obj);
 if(typeof s!=="string"||Buffer.byteLength(s)>3000000)deny("unserializable or oversized proof");
 return s;
}
function recipientKey(pem){
 if(typeof pem!=="string"||pem.length>4096)deny("invalid recipient trust key");
 let key;
 try{key=createPublicKey(pem);}catch{deny("malformed recipient trust key");}
 if(key.asymmetricKeyType!=="ed25519")deny("recipient key must be Ed25519");
 return {fingerprint:sha(key.export({format:"der",type:"spki"})),publicKeyPem:key.export({format:"pem",type:"spki"}).toString()};
}
function snapshotRows(rows){
 return sha(JSON.stringify([DOMAIN,"SNAPSHOT",rows.map(r=>[
  r.nonce,r.registry_id,r.recipient_id,r.incident_id,r.registry_head,
  r.proof_hash,r.key_fingerprint,r.state,r.receipt_signature
 ])]));
}
class DurableNonceRegistry{
 constructor(filename){
  this.db=new DatabaseSync(canonicalFile(filename),{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON");
   this.db.exec(`CREATE TABLE IF NOT EXISTS v200_challenges(
     nonce TEXT PRIMARY KEY, registry_id TEXT NOT NULL,recipient_id TEXT NOT NULL,
     incident_id TEXT NOT NULL,registry_head TEXT NOT NULL,
     proof_hash TEXT NOT NULL,key_fingerprint TEXT NOT NULL,
     proof_json TEXT NOT NULL,trust_json TEXT NOT NULL,key_pem TEXT NOT NULL,
     state TEXT NOT NULL CHECK(state IN ('PENDING','CONSUMED')),
     receipt_signature TEXT);`);
  }catch(e){this.db.close();throw e;}
 }
 close(){this.db.close();}
 issue(proof,trust,recipientPublicKeyPem,expected){
  if(!expected||typeof expected!=="object")deny("missing issue challenge");
  const nonce=id(expected.nonce),included=verifyInclusionProof(proof,trust,expected);
  const k=recipientKey(recipientPublicKeyPem);
  const proofJson=encoded(proof),trustJson=encoded(trust),proofHash=sha(proofJson);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT 1 FROM v200_challenges WHERE nonce=?").get(nonce))
     deny("nonce already issued");
   this.db.prepare("INSERT INTO v200_challenges VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").run(
     nonce,included.registryId,included.recipientId,included.incidentId,
     included.digest,proofHash,k.fingerprint,proofJson,trustJson,k.publicKeyPem,
     "PENDING",null);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"CHALLENGE_REGISTERED_ONLY",nonce,
     incidentId:included.incidentId,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 consume(proof,receipt,recipientPublicKeyPem,trust,expected){
  if(!expected||typeof expected!=="object")deny("missing expected challenge");
  const nonce=id(expected.nonce);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const row=this.db.prepare("SELECT * FROM v200_challenges WHERE nonce=?").get(nonce);
   if(!row||row.state!=="PENDING"||row.receipt_signature!==null)
     deny("unknown, consumed or invalid nonce");
   const proofJson=encoded(proof),trustJson=encoded(trust);
   const k=recipientKey(recipientPublicKeyPem);
   if(row.proof_hash!==sha(proofJson)||row.proof_json!==proofJson||
      row.trust_json!==trustJson||row.key_fingerprint!==k.fingerprint||
      row.key_pem!==k.publicKeyPem||row.recipient_id!==expected.recipientId||
      row.registry_id!==expected.registryId||row.registry_head!==expected.authenticatedHead)
     deny("challenge content or recipient binding mismatch");
   const accepted=verifyRecipientAcceptance(proof,receipt,recipientPublicKeyPem,trust,expected);
   if(accepted.incidentId!==row.incident_id)deny("stored incident mismatch");
   const update=this.db.prepare(`UPDATE v200_challenges
     SET state='CONSUMED', receipt_signature=? WHERE nonce=? AND state='PENDING'
     AND receipt_signature IS NULL`).run(receipt.signature,nonce);
   if(update.changes!==1)deny("nonce atomic CAS failed");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"ACCEPTANCE_RECORDED_ONCE_ONLY",nonce,
     incidentId:accepted.incidentId,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(authenticatedSnapshot){
  digest(authenticatedSnapshot);this.db.exec("BEGIN");
  try{
   const integrity=this.db.prepare("PRAGMA integrity_check").all();
   if(integrity.length!==1||integrity[0].integrity_check!=="ok")
     deny("corrupt durable nonce storage");
   const rows=this.db.prepare("SELECT * FROM v200_challenges ORDER BY nonce").all();
   for(const r of rows){
    const expected={nonce:id(r.nonce),registryId:id(r.registry_id),
      recipientId:id(r.recipient_id),authenticatedHead:digest(r.registry_head)};
    const proof=JSON.parse(r.proof_json),trust=JSON.parse(r.trust_json);
    const verified=verifyInclusionProof(proof,trust,expected);
    const key=recipientKey(r.key_pem);
    if(sha(r.proof_json)!==digest(r.proof_hash)||key.fingerprint!==r.key_fingerprint||
       verified.incidentId!==r.incident_id)deny("persisted nonce evidence mutated");
    if(r.state==="PENDING"){
     if(r.receipt_signature!==null)deny("pending record has receipt");
    }else if(r.state==="CONSUMED"){
     if(typeof r.receipt_signature!=="string")deny("consumed record lacks signature");
     verifyRecipientAcceptance(proof,{domain:"PALACO-INDUSTRIE/v199/full-chain-inclusion-and-recipient-acceptance/1",
       recipientId:r.recipient_id,nonce:r.nonce,signature:r.receipt_signature},
       r.key_pem,trust,expected);
    }else deny("unknown persisted challenge state");
   }
   if(snapshotRows(rows)!==authenticatedSnapshot)deny("external nonce snapshot mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_NONCE_AUDIT_ONLY",
     challenges:rows.length,digest:authenticatedSnapshot,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 snapshot(){
  // Untrusted local observation until independently authenticated as an external pin.
  const rows=this.db.prepare("SELECT * FROM v200_challenges ORDER BY nonce").all();
  return snapshotRows(rows);
 }
}
module.exports={DOMAIN,DurableNonceRegistry};
