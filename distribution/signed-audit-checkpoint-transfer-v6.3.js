'use strict';
// v6.3 signed transfer checkpoint and independent recipient acknowledgement.
// No signer, privileged database capability or authorization for release.
const {createHash,createPublicKey,verify}=require('node:crypto');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const B64=/^[A-Za-z0-9+/]{86}==$/;
const ZERO='0'.repeat(64);
const HANDOFF='palaco.distribution.audit-checkpoint-handoff.v1';
const RECEIPT='palaco.distribution.audit-checkpoint-receipt.v1';
function decimal(x,min){return Number.isSafeInteger(x)&&x>=min;}
function handoffBytes(h){
 if(!h||h.schemaVersion!==HANDOFF||!NS.test(h.namespace||'')||
  !decimal(h.sequence,1)||!HEX.test(h.digest||'')||
  !decimal(h.previousCheckpointSequence,0)||
  h.previousCheckpointSequence>=h.sequence||
  !HEX.test(h.previousCheckpointDigest||'')||
  (h.previousCheckpointSequence===0&&h.previousCheckpointDigest!==ZERO)||
  !ID.test(h.senderId||'')||!ID.test(h.recipientId||'')||
  h.senderId===h.recipientId||!ID.test(h.nonce||'')||
  !decimal(h.issuedAtMs,0)||!decimal(h.expiresAtMs,1)||
  h.expiresAtMs<=h.issuedAtMs||
  h.authorization!=='DENY'||h.go13!=='HOLD'||
  h.purpose!=='AUDIT_CHECKPOINT_ONLY')return null;
 return Buffer.from(['PALACO-AUDIT-CHECKPOINT-HANDOFF-V1',HANDOFF,
  h.namespace,String(h.sequence),h.digest,
  String(h.previousCheckpointSequence),h.previousCheckpointDigest,
  h.senderId,h.recipientId,h.nonce,String(h.issuedAtMs),
  String(h.expiresAtMs),h.authorization,h.go13,h.purpose,''].join('\n'));
}
function handoffDigest(h){
 const bytes=handoffBytes(h);
 return bytes?createHash('sha256').update(bytes).digest('hex'):null;
}
function receiptBytes(r){
 if(!r||r.schemaVersion!==RECEIPT||!NS.test(r.namespace||'')||
  !ID.test(r.recipientId||'')||!ID.test(r.nonce||'')||
  !HEX.test(r.handoffDigest||'')||!decimal(r.receivedAtMs,0)||
  r.acknowledgement!=='ARCHIVED_NO_AUTHORITY')return null;
 return Buffer.from(['PALACO-AUDIT-CHECKPOINT-RECEIPT-V1',RECEIPT,
  r.namespace,r.recipientId,r.nonce,r.handoffDigest,
  String(r.receivedAtMs),r.acknowledgement,''].join('\n'));
}
function sigValid(bytes,s,root,identityId){
 if(!bytes||!s||s.algorithm!=='Ed25519'||!ID.test(s.keyId||'')||
  !B64.test(s.signature||'')||
  Buffer.from(s.signature,'base64').toString('base64')!==s.signature||
  !root||root.identityId!==identityId||root.keyId!==s.keyId||
  root.enabled!==true||root.revoked!==false||
  typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)
  return false;
 try{
  const key=createPublicKey(root.publicKeyPem);
  return key.asymmetricKeyType==='ed25519'&&
   verify(null,bytes,key,Buffer.from(s.signature,'base64'));
 }catch(_){return false;}
}
function denied(reason){return Object.freeze({
 readiness:'BLOCKED',authorization:'DENY',go13:'HOLD',
 mayAdvance:false,mayRestore:false,mayReconcile:false,
 maySynchronize:false,mayInstall:false,mayPublish:false,
 findings:Object.freeze([reason])
});}
function verifySignedAuditCheckpointTransfer(h,s,r,a,{
 senderRoot,recipientRoot,nowMs
}={}){
 const hb=handoffBytes(h),rb=receiptBytes(r);
 if(!hb||!rb||!decimal(nowMs,0)||
  nowMs<h.issuedAtMs||nowMs>h.expiresAtMs||
  r.namespace!==h.namespace||r.recipientId!==h.recipientId||
  r.nonce!==h.nonce||r.handoffDigest!==handoffDigest(h)||
  r.receivedAtMs<h.issuedAtMs||
  r.receivedAtMs>h.expiresAtMs||
  r.receivedAtMs>nowMs)return denied('AUDIT_TRANSFER_BINDING_INVALID');
 if(!sigValid(hb,s,senderRoot,h.senderId))
  return denied('AUDIT_TRANSFER_SENDER_SIGNATURE_INVALID');
 if(!sigValid(rb,a,recipientRoot,h.recipientId))
  return denied('AUDIT_TRANSFER_RECIPIENT_SIGNATURE_INVALID');
 if(senderRoot.publicKeyPem===recipientRoot.publicKeyPem||
  senderRoot.keyId===recipientRoot.keyId)
  return denied('AUDIT_TRANSFER_INDEPENDENCE_UNPROVEN');
 return Object.freeze({
  readiness:'AUDIT_CHECKPOINT_TRANSFER_VERIFIED_NON_AUTHORIZING',
  authorization:'DENY',go13:'HOLD',sequence:h.sequence,digest:h.digest,
  mayAdvance:false,mayRestore:false,mayReconcile:false,
  maySynchronize:false,mayInstall:false,mayPublish:false,
  findings:Object.freeze([])
 });
}
module.exports={ZERO,HANDOFF,RECEIPT,handoffBytes,handoffDigest,receiptBytes,
 verifySignedAuditCheckpointTransfer,denied};
