'use strict';
// v6.8 same-transaction primary intent+outbox writer and read-only inspector.
// No external delivery, signing, lease claim, retry, merge or release API.
const {handoffBytes,handoffDigest,denied}=
 require('./signed-audit-checkpoint-transfer-v6.3');
const {senderValid}=require('./audit-transfer-pending-v6.4');
const {entryDigest}=require('./pending-intent-admission-v6.6');
const {VERSION:RECOVERY,ticketDigest,
 createAdmissionRecoveryInspector}=require('./admission-recovery-v6.7');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const MAX=10000;
const ATOMIC=[
 'SELECT out_ordinal,out_ticket_digest FROM',
 'palaco_admission_outbox.admit_intent($1,$2::bigint,$3,$4,$5,',
 '$6::bigint,$7::bigint,$8::jsonb,$9::jsonb,$10::bigint,$11,$12,$13,',
 '$14::bigint)'
].join('\n');
const SELECT=[
 'SELECT namespace,ordinal,intent_sequence,intent_entry_digest,',
 'ticket_digest,expected_prior_receipt_digest,created_at_ms',
 'FROM palaco_admission_outbox.events',
 'WHERE namespace=$1 ORDER BY ordinal ASC LIMIT 10001'
].join('\n');
const integer=(v,min=0)=>/^(0|[1-9][0-9]*)$/.test(String(v))&&
 Number.isSafeInteger(Number(v))&&Number(v)>=min?Number(v):null;
function createTransactionalAdmissionOutboxWriter({
 namespace,atomicQuery,senderRootProvider
}={}){
 if(!NS.test(namespace||'')||typeof atomicQuery!=='function'||
  typeof senderRootProvider!=='function')
  throw new TypeError('Scoped primary database and independent sender root required');
 return Object.freeze({namespace,
  async admit(intent,{ordinal,expectedPriorReceiptDigest,createdAtMs}={},signal){
   if(signal?.aborted||intent?.namespace!==namespace||
    !handoffBytes(intent?.handoff)||
    intent.handoff.namespace!==namespace||
    intent.handoff.digest!==intent.digest||
    intent.handoff.nonce!==intent.nonce||
    intent.handoff.issuedAtMs!==intent.issuedAtMs||
    handoffDigest(intent.handoff)!==intent.handoffDigest||
    integer(intent.sequence,1)===null||
    intent.sequence!==intent.handoff.sequence||
    integer(intent.dueAtMs,1)===null||
    intent.dueAtMs<=intent.issuedAtMs||
    intent.dueAtMs>intent.handoff.expiresAtMs||
    integer(ordinal,1)===null||
    integer(createdAtMs,0)===null||
    !HEX.test(expectedPriorReceiptDigest||''))
    return denied('OUTBOX_REQUEST_INVALID');
   let roots;
   try{roots=await senderRootProvider(namespace,intent.sequence,signal);}
   catch(_){return denied('OUTBOX_SENDER_ROOT_UNAVAILABLE');}
   if(signal?.aborted||
    !senderValid(intent.handoff,intent.senderSignature,roots?.senderRoot))
    return denied('OUTBOX_SENDER_SIGNATURE_INVALID');
   const row={namespace,sequence:String(intent.sequence),digest:intent.digest,
    handoff_digest:intent.handoffDigest,nonce:intent.nonce,
    issued_at_ms:String(intent.issuedAtMs),
    due_at_ms:String(intent.dueAtMs),handoff:intent.handoff,
    sender_signature:intent.senderSignature};
   const hash=entryDigest(row);
   const ticket={schemaVersion:RECOVERY,namespace,ordinal,
    intentSequence:intent.sequence,intentEntryDigest:hash,
    expectedPriorReceiptDigest,createdAtMs};
   const ticketHash=ticketDigest(ticket);
   if(!hash||!ticketHash)return denied('OUTBOX_EVIDENCE_MALFORMED');
   let result;
   try{
    result=await atomicQuery({text:ATOMIC,values:[
     namespace,intent.sequence,intent.digest,intent.handoffDigest,
     intent.nonce,intent.issuedAtMs,intent.dueAtMs,
     JSON.stringify(intent.handoff),JSON.stringify(intent.senderSignature),
     ordinal,hash,ticketHash,expectedPriorReceiptDigest,createdAtMs
    ],signal});
   }catch(_){return denied('OUTBOX_TRANSACTION_ROLLED_BACK_OR_REPLAY');}
   if(signal?.aborted||result?.rowCount!==1||
    result.rows?.length!==1||
    integer(result.rows[0].out_ordinal,1)!==ordinal||
    result.rows[0].out_ticket_digest!==ticketHash)
    return denied('OUTBOX_COMMIT_UNCONFIRMED');
   return Object.freeze({readiness:'OUTBOX_INTENT_ATOMICALLY_RECORDED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',ordinal,
    ticketDigest:ticketHash,mayAdvance:false,mayRestore:false,
    mayReconcile:false,maySynchronize:false,mayInstall:false,
    mayPublish:false,findings:Object.freeze([])});
  }
 });
}
function createTransactionalOutboxInspector({
 namespace,outboxQuery,intentQuery,admissionQuery,
 pinnedTicketProvider,pinnedAdmissionProvider,
 senderRootProvider,witnessRootProvider
}={}){
 if(!NS.test(namespace||'')||
  typeof outboxQuery!=='function'||typeof intentQuery!=='function'||
  typeof admissionQuery!=='function'||typeof pinnedTicketProvider!=='function'||
  typeof pinnedAdmissionProvider!=='function'||
  typeof senderRootProvider!=='function'||typeof witnessRootProvider!=='function'||
  outboxQuery===intentQuery||outboxQuery===admissionQuery||
  intentQuery===admissionQuery)
  throw new TypeError('Independent evidence and externally pinned archives required');
 const ticketQuery=async({values,signal})=>{
  const result=await outboxQuery({text:SELECT,values,signal});
  if(!result||!Array.isArray(result.rows)||result.rowCount!==result.rows.length||
   result.rows.length>MAX)throw Error('invalid outbox archive');
  // Strict outbox ordinal/sequence check before handing the projected
  // durable records to the v6.7 verifier.
  const rows=result.rows.map((r,i)=>{
   if(r.namespace!==namespace||integer(r.ordinal,1)!==i+1||
    integer(r.intent_sequence,1)===null||
    !HEX.test(r.ticket_digest||''))throw Error('outbox gap');
   return {namespace:r.namespace,ordinal:r.ordinal,
    intent_sequence:r.intent_sequence,
    intent_entry_digest:r.intent_entry_digest,
    expected_prior_receipt_digest:r.expected_prior_receipt_digest,
    ticket_digest:r.ticket_digest,created_at_ms:r.created_at_ms};
  });
  return {rowCount:rows.length,rows};
 };
 const verifier=createAdmissionRecoveryInspector({
  namespace,ticketQuery,intentQuery,admissionQuery,
  pinnedTicketProvider,pinnedAdmissionProvider,
  senderRootProvider,witnessRootProvider
 });
 return Object.freeze({namespace,async inspect(signal){
  const result=await verifier.inspect(signal);
  if(result.readiness!=='RECOVERY_EVIDENCE_INSPECTED_NON_AUTHORIZING')
   return denied(result.findings[0]||'OUTBOX_HISTORY_UNTRUSTED');
  return Object.freeze({
   readiness:'OUTBOX_RECOVERY_INSPECTED_NON_AUTHORIZING',
   status:result.status,authorization:'DENY',go13:'HOLD',
   queued:result.tickets,externalReceipts:result.admissions,
   unresolved:result.unresolved,mayAdvance:false,mayRestore:false,
   mayReconcile:false,maySynchronize:false,mayInstall:false,
   mayPublish:false,findings:Object.freeze([...result.findings])
  });
 }});
}
module.exports={ATOMIC,SELECT,createTransactionalAdmissionOutboxWriter,
 createTransactionalOutboxInspector};
