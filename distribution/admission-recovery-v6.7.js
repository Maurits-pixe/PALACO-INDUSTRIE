'use strict';
// v6.7 — durable reconciliation tickets for interrupted independent admission.
// Inspection and append-only ticket admission only: no retry, signing, commit,
// replay, release, deletion or automated transition across databases.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {INTENTS,senderValid}=require('./audit-transfer-pending-v6.4');
const {SELECT:ADMISSIONS,entryDigest,receiptDigest,admissionBytes}=
 require('./pending-intent-admission-v6.6');
const {canonicalRow, nextDigest, ZERO}=require('./pending-intent-continuity-v6.5');
const {denied}=require('./signed-audit-checkpoint-transfer-v6.3');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const MAX=10000;
const VERSION='palaco.distribution.admission-recovery-ticket.v1';
const TICKETS=[
 'SELECT namespace,ordinal,intent_sequence,intent_entry_digest,',
 'expected_prior_receipt_digest,ticket_digest,created_at_ms',
 'FROM palaco_admission_recovery.tickets',
 'WHERE namespace=$1 ORDER BY ordinal ASC LIMIT 10001'
].join('\n');
const INSERT=[
 'INSERT INTO palaco_admission_recovery.tickets',
 '(namespace,ordinal,intent_sequence,intent_entry_digest,',
 'expected_prior_receipt_digest,ticket_digest,created_at_ms)',
 'VALUES($1,$2::bigint,$3::bigint,$4,$5,$6,$7::bigint)',
 'RETURNING ordinal,ticket_digest'
].join('\n');
function integer(v,min=0){
 const n=Number(v);
 return /^(0|[1-9][0-9]*)$/.test(String(v))&&
  Number.isSafeInteger(n)&&n>=min?n:null;
}
function ticketBytes(t){
 if(!t||t.schemaVersion!==VERSION||!NS.test(t.namespace||'')||
  !Number.isSafeInteger(t.ordinal)||t.ordinal<1||
  !Number.isSafeInteger(t.intentSequence)||t.intentSequence<1||
  !HEX.test(t.intentEntryDigest||'')||
  !HEX.test(t.expectedPriorReceiptDigest||'')||
  !Number.isSafeInteger(t.createdAtMs)||t.createdAtMs<0)return null;
 return Buffer.from(['PALACO-ADMISSION-RECOVERY-TICKET-V6.7',VERSION,
  t.namespace,String(t.ordinal),String(t.intentSequence),
  t.intentEntryDigest,t.expectedPriorReceiptDigest,
  String(t.createdAtMs),'DENY','HOLD',''].join('\n'));
}
function ticketDigest(t){
 const bytes=ticketBytes(t);
 return bytes?createHash('sha256').update(bytes).digest('hex'):null;
}
function createAdmissionRecoveryTicketWriter({namespace,query}={}){
 if(!NS.test(namespace||'')||typeof query!=='function')
  throw new TypeError('Restricted durable ticket writer required');
 return Object.freeze({namespace,async register(ticket,signal){
  if(signal?.aborted||ticket?.namespace!==namespace)
   return denied('RECOVERY_TICKET_ABORTED_OR_FOREIGN');
  const digest=ticketDigest(ticket);
  if(!digest)return denied('RECOVERY_TICKET_MALFORMED');
  let saved;
  try{saved=await query({text:INSERT,values:[
   namespace,ticket.ordinal,ticket.intentSequence,ticket.intentEntryDigest,
   ticket.expectedPriorReceiptDigest,digest,ticket.createdAtMs
  ],signal});}catch(_){return denied('RECOVERY_TICKET_REPLAY_OR_STORE_UNAVAILABLE');}
  if(signal?.aborted||saved?.rowCount!==1||saved.rows?.length!==1||
   integer(saved.rows[0].ordinal,1)!==ticket.ordinal||
   saved.rows[0].ticket_digest!==digest)
   return denied('RECOVERY_TICKET_UNCONFIRMED');
  return Object.freeze({readiness:'RECOVERY_TICKET_DURABLE_NON_AUTHORIZING',
   authorization:'DENY',go13:'HOLD',ordinal:ticket.ordinal,
   ticketDigest:digest,mayAdvance:false,mayRestore:false,
   mayReconcile:false,maySynchronize:false,mayInstall:false,
   mayPublish:false,findings:Object.freeze([])});
 }});
}
// This inspection is intentionally stricter than best-effort reconciliation.
// A known ticket is not proof of external admission. An external signed receipt
// is not authorization to mark a ticket settled. The caller must review.
function createAdmissionRecoveryInspector({
 namespace,ticketQuery,intentQuery,admissionQuery,
 pinnedTicketProvider,pinnedAdmissionProvider,
 senderRootProvider,witnessRootProvider
}={}){
 if(!NS.test(namespace||'')||typeof ticketQuery!=='function'||
  typeof intentQuery!=='function'||typeof admissionQuery!=='function'||
  ticketQuery===intentQuery||ticketQuery===admissionQuery||
  intentQuery===admissionQuery||
  typeof pinnedTicketProvider!=='function'||
  typeof pinnedAdmissionProvider!=='function'||
  typeof senderRootProvider!=='function'||typeof witnessRootProvider!=='function')
  throw new TypeError('Separate archives and independent high-watermark pins required');
 return Object.freeze({namespace,async inspect(signal){
  if(signal?.aborted)return denied('RECOVERY_INSPECTION_ABORTED');
  let tickets,intents,admissions,ticketPin,admissionPin;
  try{
   [tickets,intents,admissions,ticketPin,admissionPin]=await Promise.all([
    ticketQuery({text:TICKETS,values:[namespace],signal}),
    intentQuery({text:INTENTS,values:[namespace],signal}),
    admissionQuery({text:ADMISSIONS,values:[namespace],signal}),
    pinnedTicketProvider(namespace,signal),
    pinnedAdmissionProvider(namespace,signal)
   ]);
  }catch(_){return denied('RECOVERY_SOURCE_UNAVAILABLE');}
  if(signal?.aborted)return denied('RECOVERY_INSPECTION_ABORTED');
  if(![tickets,intents,admissions].every(x=>
   x&&Array.isArray(x.rows)&&x.rowCount===x.rows.length&&
   x.rows.length<=MAX)||
   !tickets.rows.length||!intents.rows.length||
   tickets.rows.length!==intents.rows.length||
   admissions.rows.length>tickets.rows.length)
   return denied('RECOVERY_ARCHIVE_GAP_OR_ROLLBACK');
  const ticketOrdinal=integer(ticketPin?.ordinal,1);
  const admissionOrdinal=integer(admissionPin?.ordinal,0);
  if(ticketOrdinal===null||ticketOrdinal>tickets.rows.length||
   !HEX.test(ticketPin?.digest||'')||
   admissionOrdinal===null||admissionOrdinal>admissions.rows.length||
   (admissionOrdinal>0&&!HEX.test(admissionPin?.digest||''))||
   (admissionOrdinal===0&&admissionPin?.digest!==ZERO))
   return denied('RECOVERY_INDEPENDENT_PIN_UNAVAILABLE');
  let previousReceipt=ZERO,priorChain=ZERO,priorSequence=0;
  let lastTicketHash=null,knownTicketPin=null,knownAdmissionPin=ZERO;
  for(let i=0;i<tickets.rows.length;i++){
   if(signal?.aborted)return denied('RECOVERY_INSPECTION_ABORTED');
   const t=tickets.rows[i],intent=intents.rows[i];
   const ordinal=integer(t?.ordinal,1),sequence=integer(t?.intent_sequence,1);
   const created=integer(t?.created_at_ms,0);
   const seq=integer(intent?.sequence,1);
   if(t?.namespace!==namespace||intent?.namespace!==namespace||
    ordinal!==i+1||sequence===null||seq!==sequence||
    seq<=priorSequence||created===null||
    !canonicalRow(intent)||t.intent_entry_digest!==entryDigest(intent))
    return denied('RECOVERY_TICKET_INTENT_MISMATCH');
   let sender;
   try{sender=await senderRootProvider(namespace,seq,signal);}
   catch(_){return denied('RECOVERY_SENDER_TRUST_UNAVAILABLE');}
   if(!senderValid(intent.handoff,intent.sender_signature,sender?.senderRoot))
    return denied('RECOVERY_SENDER_SIGNATURE_INVALID');
   const ticket={schemaVersion:VERSION,namespace,ordinal,
    intentSequence:sequence,intentEntryDigest:t.intent_entry_digest,
    expectedPriorReceiptDigest:t.expected_prior_receipt_digest,
    createdAtMs:created};
   const digest=ticketDigest(ticket);
   if(!digest||digest!==t.ticket_digest)return denied('RECOVERY_TICKET_TAMPERED');
   if(ordinal===ticketOrdinal)knownTicketPin=digest;
   if(i<admissions.rows.length){
    const a=admissions.rows[i];
    const aOrdinal=integer(a?.ordinal,1),aSequence=integer(a?.intent_sequence,1);
    const time=integer(a?.observed_at_ms,0);
    const chain=nextDigest(priorChain,intent);
    if(a?.namespace!==namespace||aOrdinal!==ordinal||
     aSequence!==seq||time===null||
     a.intent_entry_digest!==t.intent_entry_digest||
     a.intent_chain_digest!==chain||
     a.previous_receipt_digest!==previousReceipt||
     t.expected_prior_receipt_digest!==previousReceipt||
     !ID.test(a.key_id||'')||!HEX.test(a.receipt_digest||''))
     return denied('RECOVERY_ADMISSION_CONFLICT');
    const statement={schemaVersion:
     'palaco.distribution.pending-intent-admission.v1',namespace,
     ordinal,intentSequence:seq,intentEntryDigest:a.intent_entry_digest,
     intentChainDigest:a.intent_chain_digest,
     previousReceiptDigest:a.previous_receipt_digest,
     witnessId:a.witness_id,observedAtMs:time,authorization:'DENY',
     go13:'HOLD',purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
    const signed=admissionBytes(statement);
    if(!signed||
     receiptDigest(statement,a.key_id,a.signature)!==a.receipt_digest)
     return denied('RECOVERY_ADMISSION_DIGEST_INVALID');
    let witness;
    try{witness=await witnessRootProvider(namespace,statement.witnessId,
     a.key_id,signal);}
    catch(_){return denied('RECOVERY_WITNESS_TRUST_UNAVAILABLE');}
    if(!witness||witness.witnessId!==statement.witnessId||
     witness.keyId!==a.key_id||witness.enabled!==true||
     witness.revoked!==false||
     typeof witness.publicKeyPem!=='string'||witness.publicKeyPem.length>4096)
     return denied('RECOVERY_WITNESS_TRUST_INVALID');
    try{
     const key=createPublicKey(witness.publicKeyPem);
     if(key.asymmetricKeyType!=='ed25519'||
      !verify(null,signed,key,Buffer.from(a.signature,'base64')))
      return denied('RECOVERY_WITNESS_SIGNATURE_INVALID');
    }catch(_){return denied('RECOVERY_WITNESS_SIGNATURE_INVALID');}
    previousReceipt=a.receipt_digest;
    if(ordinal===admissionOrdinal)knownAdmissionPin=previousReceipt;
   }else if(t.expected_prior_receipt_digest!==previousReceipt){
    // A pre-written ticket may refer to the prior receipt, but cannot
    // claim that a non-existent witness has already accepted it.
    return denied('RECOVERY_UNKNOWN_PREDECESSOR');
   }
   priorChain=nextDigest(priorChain,intent);
   if(!priorChain)return denied('RECOVERY_INTENT_CHAIN_INVALID');
   priorSequence=seq;lastTicketHash=digest;
  }
  if(knownTicketPin!==ticketPin.digest||
   knownAdmissionPin!==admissionPin.digest)
   return denied('RECOVERY_PINNED_FORK_OR_ROLLBACK');
  const status=admissions.rows.length===tickets.rows.length?
   'WITNESSED_PENDING_HUMAN_REVIEW':'AWAITING_EXTERNAL_WITNESS';
  return Object.freeze({
   readiness:'RECOVERY_EVIDENCE_INSPECTED_NON_AUTHORIZING',
   status,authorization:'DENY',go13:'HOLD',
   tickets:tickets.rows.length,admissions:admissions.rows.length,
   unresolved:tickets.rows.length-admissions.rows.length,
   lastTicketDigest:lastTicketHash,
   mayAdvance:false,mayRestore:false,mayReconcile:false,
   maySynchronize:false,mayInstall:false,mayPublish:false,
   findings:Object.freeze(status==='AWAITING_EXTERNAL_WITNESS'?
    ['RECOVERY_EXTERNAL_ADMISSION_MISSING']:[])
  });
 }});
}
module.exports={VERSION,TICKETS,INSERT,ticketBytes,ticketDigest,
 createAdmissionRecoveryTicketWriter,createAdmissionRecoveryInspector};
