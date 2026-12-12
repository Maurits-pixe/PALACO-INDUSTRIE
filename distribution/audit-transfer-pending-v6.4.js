'use strict';
// v6.4 pre-transfer durable intent and independent reconciliation.
// No automated settlement, retries, repair, release or key issuance.
const {createPublicKey,verify}=require('node:crypto');
const {handoffBytes,handoffDigest,verifySignedAuditCheckpointTransfer,denied}=
 require('./signed-audit-checkpoint-transfer-v6.3');
const {createChainedAuditVerifier}=
 require('./proof-audit-chain-v6.2');
const {createAuditCustodyObserver,SELECT:RECEIPTS}=
 require('./audit-checkpoint-custody-v6.3');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const B64=/^[A-Za-z0-9+/]{86}==$/;
const MAX=10000;
const INTENTS=[
 'SELECT namespace,sequence,digest,handoff_digest,nonce,',
 'issued_at_ms,due_at_ms,handoff,sender_signature',
 'FROM palaco_audit_transfer_pending.intents',
 'WHERE namespace=$1 ORDER BY sequence ASC LIMIT 10001'
].join('\n');
const INSERT=[
 'INSERT INTO palaco_audit_transfer_pending.intents',
 '(namespace,sequence,digest,handoff_digest,nonce,issued_at_ms,due_at_ms,',
 'handoff,sender_signature)',
 'VALUES($1,$2::bigint,$3,$4,$5,$6::bigint,$7::bigint,$8::jsonb,$9::jsonb)',
 'RETURNING sequence,handoff_digest'
].join('\n');
const integer=(n,min)=>/^(0|[1-9][0-9]*)$/.test(String(n))&&
 Number.isSafeInteger(Number(n))&&Number(n)>=min?Number(n):null;
function senderValid(h,s,root){
 if(!root||root.identityId!==h.senderId||
  root.enabled!==true||root.revoked!==false||
  root.keyId!==s?.keyId||s?.algorithm!=='Ed25519'||
  !ID.test(s.keyId||'')||!B64.test(s.signature||'')||
  Buffer.from(s.signature,'base64').toString('base64')!==s.signature||
  typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)
  return false;
 try{
  const key=createPublicKey(root.publicKeyPem);
  return key.asymmetricKeyType==='ed25519'&&
   verify(null,handoffBytes(h),key,Buffer.from(s.signature,'base64'));
 }catch(_){return false;}
}
function createPendingAuditTransferRecorder({
 namespace,auditQuery,intentQuery,trustRootsProvider,clock
}={}){
 if(!NS.test(namespace||'')||typeof auditQuery!=='function'||
  typeof intentQuery!=='function'||auditQuery===intentQuery||
  typeof trustRootsProvider!=='function'||typeof clock!=='function')
  throw new TypeError('Separate audit source, intent archive and clock required');
 return Object.freeze({namespace,async record(h,s,dueAtMs,signal){
  if(signal?.aborted||h?.namespace!==namespace||
   !handoffBytes(h)||integer(dueAtMs,0)===null||
   dueAtMs<h.issuedAtMs||dueAtMs>h.expiresAtMs)
   return denied('AUDIT_PENDING_INTENT_INVALID');
  let now,roots;
  try{
   now=clock();roots=await trustRootsProvider(namespace,h.sequence,signal);
  }catch(_){return denied('AUDIT_PENDING_TRUST_UNAVAILABLE');}
  if(signal?.aborted||integer(now,0)===null||
   now<h.issuedAtMs||now>h.expiresAtMs||
   !senderValid(h,s,roots?.senderRoot))
   return denied('AUDIT_PENDING_SENDER_UNTRUSTED');
  const verifier=createChainedAuditVerifier({
   namespace,query:auditQuery,
   pinnedHeadProvider:async()=>({sequence:h.sequence,digest:h.digest})
  });
  const history=await verifier.inspect(signal);
  if(history.readiness!=='PROOF_AUDIT_CHAIN_VERIFIED_NON_AUTHORIZING'||
   history.sequence!==h.sequence||history.digest!==h.digest)
   return denied('AUDIT_PENDING_SOURCE_INCONSISTENT');
  if(signal?.aborted)return denied('AUDIT_PENDING_ABORTED');
  let saved;
  try{
   saved=await intentQuery({text:INSERT,values:[
    namespace,h.sequence,h.digest,handoffDigest(h),h.nonce,
    h.issuedAtMs,dueAtMs,JSON.stringify(h),JSON.stringify(s)
   ],signal});
  }catch(_){return denied('AUDIT_PENDING_INSERT_OR_REPLAY');}
  if(signal?.aborted||saved?.rowCount!==1||saved.rows?.length!==1||
   integer(saved.rows[0].sequence,1)!==h.sequence||
   saved.rows[0].handoff_digest!==handoffDigest(h))
   return denied('AUDIT_PENDING_INSERT_UNCONFIRMED');
  return Object.freeze({readiness:'AUDIT_TRANSFER_PENDING_RECORDED_NON_AUTHORIZING',
   authorization:'DENY',go13:'HOLD',sequence:h.sequence,
   mayAdvance:false,mayRestore:false,mayReconcile:false,
   maySynchronize:false,mayInstall:false,mayPublish:false,
   findings:Object.freeze([])});
 }});
}
function createPendingAuditTransferInspector({
 namespace,intentQuery,custodyQuery,trustRootsProvider,
 pinnedCustodyHeadProvider,clock
}={}){
 if(!NS.test(namespace||'')||typeof intentQuery!=='function'||
  typeof custodyQuery!=='function'||intentQuery===custodyQuery||
  typeof trustRootsProvider!=='function'||
  typeof pinnedCustodyHeadProvider!=='function'||typeof clock!=='function')
  throw new TypeError('Independent custody, intent ledger and pin required');
 return Object.freeze({namespace,async inspect(signal){
  if(signal?.aborted)return denied('AUDIT_PENDING_ABORTED');
  let intents,receipts,now;
  try{
   now=clock();
   [intents,receipts]=await Promise.all([
    intentQuery({text:INTENTS,values:[namespace],signal}),
    custodyQuery({text:RECEIPTS,values:[namespace],signal})
   ]);
  }catch(_){return denied('AUDIT_PENDING_SOURCE_UNAVAILABLE');}
  if(signal?.aborted||integer(now,0)===null)
   return denied('AUDIT_PENDING_CLOCK_OR_ABORT');
  if(!intents||!Array.isArray(intents.rows)||intents.rowCount!==intents.rows.length||
   !receipts||!Array.isArray(receipts.rows)||
   receipts.rowCount!==receipts.rows.length||
   intents.rows.length===0||intents.rows.length>MAX||
   receipts.rows.length>MAX)
   return denied('AUDIT_PENDING_ARCHIVE_INVALID');
  const bySeq=new Map();
  for(const row of receipts.rows){
   const n=integer(row?.sequence,1);
   if(row.namespace!==namespace||n===null||bySeq.has(n))
    return denied('AUDIT_PENDING_CUSTODY_DUPLICATE_OR_FOREIGN');
   bySeq.set(n,row);
  }
  let prior=0,unconfirmed=0,overdue=0;
  const seen=new Set();
  for(const intent of intents.rows){
   if(signal?.aborted)return denied('AUDIT_PENDING_ABORTED');
   const n=integer(intent?.sequence,1);
   const due=integer(intent?.due_at_ms,0);
   const issued=integer(intent?.issued_at_ms,0);
   const h=intent?.handoff;
   if(intent.namespace!==namespace||n===null||n<=prior||
    due===null||issued===null||!h||!handoffBytes(h)||
    h.sequence!==n||h.namespace!==namespace||
    h.digest!==intent.digest||h.nonce!==intent.nonce||
    h.issuedAtMs!==issued||due<issued||due>h.expiresAtMs||
    intent.handoff_digest!==handoffDigest(h))
    return denied('AUDIT_PENDING_INTENT_CONTENT_INVALID');
   if(seen.has(intent.nonce))return denied('AUDIT_PENDING_NONCE_REPLAY');
   seen.add(intent.nonce);
   let roots;
   try{roots=await trustRootsProvider(namespace,n,signal);}
   catch(_){return denied('AUDIT_PENDING_TRUST_UNAVAILABLE');}
   if(!senderValid(h,intent.sender_signature,roots?.senderRoot))
    return denied('AUDIT_PENDING_SIGNATURE_INVALID');
   const custody=bySeq.get(n);
   if(!custody){
    unconfirmed++;
    if(now>due)overdue++;
   }else{
    if(custody.namespace!==namespace||custody.sequence===undefined||
     custody.digest!==h.digest||custody.nonce!==h.nonce||
     custody.handoff_digest!==intent.handoff_digest||
     handoffDigest(custody.handoff)!==intent.handoff_digest||
     custody.sender_signature?.algorithm!==intent.sender_signature?.algorithm||
     custody.sender_signature?.keyId!==intent.sender_signature?.keyId||
     custody.sender_signature?.signature!==intent.sender_signature?.signature)
     return denied('AUDIT_PENDING_RECEIPT_CONFLICT');
    const receipt=custody.recipient_receipt;
    const proof=verifySignedAuditCheckpointTransfer(
     h,intent.sender_signature,receipt,custody.recipient_signature,{
      ...roots,nowMs:receipt?.receivedAtMs
     });
    if(proof.readiness!=='AUDIT_CHECKPOINT_TRANSFER_VERIFIED_NON_AUTHORIZING'||
     receipt.receivedAtMs>due)
     return denied('AUDIT_PENDING_RECEIPT_INVALID_OR_LATE');
    bySeq.delete(n);
   }
   prior=n;
  }
  if(bySeq.size)return denied('AUDIT_PENDING_ORPHAN_RECEIPT');
  if(unconfirmed)
   return denied(overdue?'AUDIT_PENDING_OVERDUE_RECEIPT':
    'AUDIT_PENDING_RECEIPT_MISSING');
  const witness=createAuditCustodyObserver({
   namespace,custodyQuery,trustRootsProvider,
   pinnedHeadProvider:pinnedCustodyHeadProvider
  });
  const confirmed=await witness.inspect(signal);
  if(confirmed.readiness!=='AUDIT_CUSTODY_HISTORY_VERIFIED_NON_AUTHORIZING')
   return denied('AUDIT_PENDING_CUSTODY_HISTORY_UNTRUSTED');
  return Object.freeze({
   readiness:'AUDIT_TRANSFER_ALL_RECEIPTS_VERIFIED_NON_AUTHORIZING',
   authorization:'DENY',go13:'HOLD',count:intents.rows.length,
   mayAdvance:false,mayRestore:false,mayReconcile:false,
   maySynchronize:false,mayInstall:false,mayPublish:false,
   findings:Object.freeze([])
  });
 }});
}
module.exports={INTENTS,INSERT,senderValid,
 createPendingAuditTransferRecorder,createPendingAuditTransferInspector};
