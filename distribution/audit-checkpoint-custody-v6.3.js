'use strict';
// v6.3: verify full source chain, dual-signed transfer, and independent
// immutable external receipt. No auto-repair, signer or authority gate.
const {createChainedAuditVerifier}=
 require('./proof-audit-chain-v6.2');
const {ZERO,handoffDigest,verifySignedAuditCheckpointTransfer,denied}=
 require('./signed-audit-checkpoint-transfer-v6.3');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const INSERT=[
 'INSERT INTO palaco_audit_checkpoint_custody.receipts',
 '(namespace,sequence,digest,previous_checkpoint_sequence,',
 'previous_checkpoint_digest,nonce,handoff_digest,handoff,',
 'sender_signature,recipient_receipt,recipient_signature)',
 'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb)',
 'RETURNING sequence,digest,nonce'
].join('\n');
const SELECT=[
 'SELECT namespace,sequence,digest,previous_checkpoint_sequence,',
 'previous_checkpoint_digest,nonce,handoff_digest,handoff,',
 'sender_signature,recipient_receipt,recipient_signature',
 'FROM palaco_audit_checkpoint_custody.receipts',
 'WHERE namespace=$1 ORDER BY sequence ASC LIMIT 10001'
].join('\n');
const validSeq=x=>Number.isSafeInteger(Number(x))&&
 /^(0|[1-9][0-9]*)$/.test(String(x))?Number(x):null;
function createAuditCheckpointReceiver({
 namespace,auditQuery,custodyQuery,trustRootsProvider,clock
}={}){
 if(!NS.test(namespace||'')||typeof auditQuery!=='function'||
  typeof custodyQuery!=='function'||auditQuery===custodyQuery||
  typeof trustRootsProvider!=='function'||typeof clock!=='function')
  throw new TypeError('Independent signed custodian and audit source required');
 return Object.freeze({namespace,
  async receive(h,s,r,a,signal){
   if(signal?.aborted||h?.namespace!==namespace)return denied('AUDIT_CUSTODY_ABORTED_OR_NAMESPACE');
   let roots,now;
   try{
    now=clock();
    roots=await trustRootsProvider(namespace,h.sequence,signal);
   }catch(_){return denied('AUDIT_CUSTODY_TRUST_UNAVAILABLE');}
   if(signal?.aborted||!roots)return denied('AUDIT_CUSTODY_TRUST_UNAVAILABLE');
   const proof=verifySignedAuditCheckpointTransfer(h,s,r,a,{
    ...roots,nowMs:now});
   if(proof.readiness!=='AUDIT_CHECKPOINT_TRANSFER_VERIFIED_NON_AUTHORIZING')
    return denied(proof.findings[0]||'AUDIT_CUSTODY_SIGNED_TRANSFER_INVALID');
   const source=createChainedAuditVerifier({
    namespace,query:auditQuery,
    pinnedHeadProvider:async()=>({sequence:h.sequence,digest:h.digest})
   });
   const sourceResult=await source.inspect(signal);
   if(sourceResult.readiness!=='PROOF_AUDIT_CHAIN_VERIFIED_NON_AUTHORIZING'||
    sourceResult.sequence!==h.sequence||sourceResult.digest!==h.digest)
    return denied('AUDIT_CUSTODY_SOURCE_INCONSISTENT');
   if(signal?.aborted)return denied('AUDIT_CUSTODY_ABORTED');
   let stored;
   try{stored=await custodyQuery({text:INSERT,values:[
    namespace,h.sequence,h.digest,h.previousCheckpointSequence,
    h.previousCheckpointDigest,h.nonce,handoffDigest(h),
    JSON.stringify(h),JSON.stringify(s),JSON.stringify(r),
    JSON.stringify(a)
   ],signal});}catch(_){return denied('AUDIT_CUSTODY_INSERT_REPLAY_OR_FORK');}
   if(signal?.aborted||stored?.rowCount!==1||
    stored.rows?.length!==1||
    validSeq(stored.rows[0].sequence)!==h.sequence||
    stored.rows[0].digest!==h.digest||stored.rows[0].nonce!==h.nonce)
    return denied('AUDIT_CUSTODY_RECEIPT_UNCONFIRMED');
   return Object.freeze({
    readiness:'AUDIT_CHECKPOINT_CUSTODIED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',sequence:h.sequence,digest:h.digest,
    mayAdvance:false,mayRestore:false,mayReconcile:false,
    maySynchronize:false,mayInstall:false,mayPublish:false,
    findings:Object.freeze([])
   });
  }
 });
}
function createAuditCustodyObserver({
 namespace,custodyQuery,trustRootsProvider,pinnedHeadProvider
}={}){
 if(!NS.test(namespace||'')||typeof custodyQuery!=='function'||
  typeof trustRootsProvider!=='function'||
  typeof pinnedHeadProvider!=='function')
  throw new TypeError('External immutable custody and independent pin required');
 return Object.freeze({namespace,
  async inspect(signal){
   if(signal?.aborted)return denied('AUDIT_CUSTODY_ABORTED');
   let data,pin;
   try{[data,pin]=await Promise.all([
    custodyQuery({text:SELECT,values:[namespace],signal}),
    pinnedHeadProvider(namespace,signal)
   ]);}catch(_){return denied('AUDIT_CUSTODY_SOURCE_UNAVAILABLE');}
   if(signal?.aborted)return denied('AUDIT_CUSTODY_ABORTED');
   if(!data||!Array.isArray(data.rows)||
    data.rowCount!==data.rows.length||data.rows.length<1||
    data.rows.length>10000)return denied('AUDIT_CUSTODY_MISSING_OR_OVERSIZED');
   const pinSequence=validSeq(pin?.sequence);
   if(pinSequence===null||pinSequence<1||!HEX.test(pin?.digest||''))
    return denied('AUDIT_CUSTODY_PIN_MISSING');
   let priorSequence=0,priorDigest=ZERO,atPin=null;
   for(const row of data.rows){
    if(signal?.aborted)return denied('AUDIT_CUSTODY_ABORTED');
    const h=row.handoff,r=row.recipient_receipt;
    const seq=validSeq(row.sequence),prev=validSeq(row.previous_checkpoint_sequence);
    if(!h||!r||row.namespace!==namespace||seq===null||
     seq<=priorSequence||prev!==priorSequence||
     row.previous_checkpoint_digest!==priorDigest||
     h.namespace!==namespace||h.sequence!==seq||h.digest!==row.digest||
     h.previousCheckpointSequence!==prev||
     h.previousCheckpointDigest!==priorDigest||
     h.nonce!==row.nonce||row.handoff_digest!==handoffDigest(h)||
     r.handoffDigest!==row.handoff_digest)
     return denied('AUDIT_CUSTODY_LINEAGE_INVALID');
    let roots;
    try{roots=await trustRootsProvider(namespace,seq,signal);}
    catch(_){return denied('AUDIT_CUSTODY_TRUST_UNAVAILABLE');}
    if(!roots)return denied('AUDIT_CUSTODY_TRUST_UNAVAILABLE');
    const proof=verifySignedAuditCheckpointTransfer(
     h,row.sender_signature,r,row.recipient_signature,{
      ...roots,nowMs:r.receivedAtMs
     });
    if(proof.readiness!=='AUDIT_CHECKPOINT_TRANSFER_VERIFIED_NON_AUTHORIZING')
     return denied('AUDIT_CUSTODY_SIGNATURE_INVALID');
    priorSequence=seq;priorDigest=row.digest;
    if(seq===pinSequence)atPin=priorDigest;
   }
   if(!atPin||atPin!==pin.digest)
    return denied('AUDIT_CUSTODY_ROLLBACK_OR_FORK');
   return Object.freeze({
    readiness:'AUDIT_CUSTODY_HISTORY_VERIFIED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',
    sequence:priorSequence,digest:priorDigest,
    receipts:data.rows.length,mayAdvance:false,mayRestore:false,
    mayReconcile:false,maySynchronize:false,mayInstall:false,
    mayPublish:false,findings:Object.freeze([])
   });
  }
 });
}
module.exports={INSERT,SELECT,createAuditCheckpointReceiver,
 createAuditCustodyObserver};
