'use strict';
// v6.6 independently signed admission for EVERY durable pending intent.
// Read-only verifier and restricted receipt writer; no signing or release.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {INTENTS,senderValid}=require('./audit-transfer-pending-v6.4');
const {canonicalRow,nextDigest,ZERO}=require('./pending-intent-continuity-v6.5');
const {denied}=require('./signed-audit-checkpoint-transfer-v6.3');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const B64=/^[A-Za-z0-9+/]{86}==$/;
const VERSION='palaco.distribution.pending-intent-admission.v1';
const MAX=10000;
const SELECT=[
 'SELECT namespace,ordinal,intent_sequence,intent_entry_digest,',
 'intent_chain_digest,previous_receipt_digest,witness_id,key_id,',
 'observed_at_ms,signature,receipt_digest',
 'FROM palaco_pending_intent_admission.receipts',
 'WHERE namespace=$1 ORDER BY ordinal ASC LIMIT 10001'
].join('\n');
const INSERT=[
 'INSERT INTO palaco_pending_intent_admission.receipts',
 '(namespace,ordinal,intent_sequence,intent_entry_digest,intent_chain_digest,',
 'previous_receipt_digest,witness_id,key_id,observed_at_ms,signature,receipt_digest)',
 'VALUES($1,$2::bigint,$3::bigint,$4,$5,$6,$7,$8,$9::bigint,$10,$11)',
 'RETURNING ordinal,receipt_digest'
].join('\n');
function integer(value,min=0){
 const n=Number(value);
 return /^(0|[1-9][0-9]*)$/.test(String(value))&&
  Number.isSafeInteger(n)&&n>=min?n:null;
}
function entryDigest(intent){
 const bytes=canonicalRow(intent);
 return bytes?createHash('sha256').update(Buffer.concat([
  Buffer.from('PALACO-PENDING-ADMISSION-ENTRY-V6.6\n'),bytes
 ])).digest('hex'):null;
}
function admissionBytes(a){
 if(!a||a.schemaVersion!==VERSION||!NS.test(a.namespace||'')||
  !Number.isSafeInteger(a.ordinal)||a.ordinal<1||
  !Number.isSafeInteger(a.intentSequence)||a.intentSequence<1||
  !HEX.test(a.intentEntryDigest||'')||!HEX.test(a.intentChainDigest||'')||
  !HEX.test(a.previousReceiptDigest||'')||!ID.test(a.witnessId||'')||
  !Number.isSafeInteger(a.observedAtMs)||a.observedAtMs<0||
  a.authorization!=='DENY'||a.go13!=='HOLD'||
  a.purpose!=='INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY')return null;
 return Buffer.from(['PALACO-PENDING-INTENT-ADMISSION-V6.6',VERSION,
  a.namespace,String(a.ordinal),String(a.intentSequence),a.intentEntryDigest,
  a.intentChainDigest,a.previousReceiptDigest,a.witnessId,
  String(a.observedAtMs),a.authorization,a.go13,a.purpose,''].join('\n'));
}
function receiptDigest(a,keyId,signature){
 const bytes=admissionBytes(a);
 if(!bytes||!ID.test(keyId||'')||!B64.test(signature||'')||
  Buffer.from(signature,'base64').toString('base64')!==signature)return null;
 return createHash('sha256').update(Buffer.concat([
  Buffer.from('PALACO-PENDING-ADMISSION-RECEIPT-DIGEST-V6.6\n'),
  bytes,Buffer.from(keyId+'\n'+signature+'\n')
 ])).digest('hex');
}
function decode(row){
 const ordinal=integer(row?.ordinal,1);
 const sequence=integer(row?.intent_sequence,1);
 const time=integer(row?.observed_at_ms,0);
 if(ordinal===null||sequence===null||time===null)return null;
 return {schemaVersion:VERSION,namespace:row.namespace,ordinal,
  intentSequence:sequence,intentEntryDigest:row.intent_entry_digest,
  intentChainDigest:row.intent_chain_digest,
  previousReceiptDigest:row.previous_receipt_digest,
  witnessId:row.witness_id,observedAtMs:time,
  authorization:'DENY',go13:'HOLD',
  purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
}
async function verifyAdmission(row,rootProvider,signal){
 const a=decode(row),bytes=admissionBytes(a);
 if(!bytes||!ID.test(row.key_id||'')||!B64.test(row.signature||'')||
  !HEX.test(row.receipt_digest||'')||
  receiptDigest(a,row.key_id,row.signature)!==row.receipt_digest)return false;
 let root;
 try{root=await rootProvider(a.namespace,a.witnessId,row.key_id,signal);}
 catch(_){return false;}
 if(!root||root.witnessId!==a.witnessId||root.keyId!==row.key_id||
  root.enabled!==true||root.revoked!==false||
  typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)return false;
 try{
  const key=createPublicKey(root.publicKeyPem);
  return key.asymmetricKeyType==='ed25519'&&
   verify(null,bytes,key,Buffer.from(row.signature,'base64'));
 }catch(_){return false;}
}
function createPendingAdmissionReceiptWriter({namespace,query,rootProvider}={}){
 if(!NS.test(namespace||'')||typeof query!=='function'||
  typeof rootProvider!=='function')
  throw new TypeError('Separate restricted witness query and root required');
 return Object.freeze({namespace,
  async store(admission,keyId,signature,signal){
   if(signal?.aborted||admission?.namespace!==namespace)
    return denied('PENDING_ADMISSION_ABORTED_OR_NAMESPACE');
   const digest=receiptDigest(admission,keyId,signature);
   if(!digest)return denied('PENDING_ADMISSION_INVALID');
   const row={namespace,ordinal:String(admission.ordinal),
    intent_sequence:String(admission.intentSequence),
    intent_entry_digest:admission.intentEntryDigest,
    intent_chain_digest:admission.intentChainDigest,
    previous_receipt_digest:admission.previousReceiptDigest,
    witness_id:admission.witnessId,key_id:keyId,
    observed_at_ms:String(admission.observedAtMs),signature,
    receipt_digest:digest};
   if(!await verifyAdmission(row,rootProvider,signal))
    return denied('PENDING_ADMISSION_SIGNATURE_INVALID');
   let saved;
   try{saved=await query({text:INSERT,values:[
    namespace,admission.ordinal,admission.intentSequence,
    admission.intentEntryDigest,admission.intentChainDigest,
    admission.previousReceiptDigest,admission.witnessId,keyId,
    admission.observedAtMs,signature,digest
   ],signal});}catch(_){return denied('PENDING_ADMISSION_INSERT_REPLAY_OR_FORK');}
   if(signal?.aborted||saved?.rowCount!==1||saved.rows?.length!==1||
    integer(saved.rows[0].ordinal,1)!==admission.ordinal||
    saved.rows[0].receipt_digest!==digest)
    return denied('PENDING_ADMISSION_WRITE_UNCONFIRMED');
   return Object.freeze({readiness:'PENDING_ADMISSION_RECEIPT_STORED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',ordinal:admission.ordinal,
    receiptDigest:digest,mayAdvance:false,mayRestore:false,
    mayReconcile:false,maySynchronize:false,mayInstall:false,
    mayPublish:false,findings:Object.freeze([])});
  }
 });
}
function createPendingAdmissionContinuityVerifier({
 namespace,intentQuery,admissionQuery,senderRootProvider,
 witnessRootProvider,pinnedAdmissionProvider
}={}){
 if(!NS.test(namespace||'')||typeof intentQuery!=='function'||
  typeof admissionQuery!=='function'||intentQuery===admissionQuery||
  typeof senderRootProvider!=='function'||typeof witnessRootProvider!=='function'||
  typeof pinnedAdmissionProvider!=='function')
  throw new TypeError('Separate admission and intent stores, roots and pin required');
 return Object.freeze({namespace,async inspect(signal){
  if(signal?.aborted)return denied('PENDING_ADMISSION_ABORTED');
  let intents,admissions,pin;
  try{
   [intents,admissions,pin]=await Promise.all([
    intentQuery({text:INTENTS,values:[namespace],signal}),
    admissionQuery({text:SELECT,values:[namespace],signal}),
    pinnedAdmissionProvider(namespace,signal)
   ]);
  }catch(_){return denied('PENDING_ADMISSION_SOURCE_UNAVAILABLE');}
  if(signal?.aborted)return denied('PENDING_ADMISSION_ABORTED');
  if(!intents||!admissions||!Array.isArray(intents.rows)||
   !Array.isArray(admissions.rows)||
   intents.rowCount!==intents.rows.length||
   admissions.rowCount!==admissions.rows.length||
   !intents.rows.length||intents.rows.length>MAX||
   !admissions.rows.length||admissions.rows.length>MAX)
   return denied('PENDING_ADMISSION_ARCHIVE_MISSING');
  const pinOrdinal=integer(pin?.ordinal,1);
  if(pinOrdinal===null||!HEX.test(pin?.digest||''))
   return denied('PENDING_ADMISSION_PIN_MISSING');
  if(admissions.rows.length!==intents.rows.length||
   admissions.rows.length<pinOrdinal)
   return denied('PENDING_ADMISSION_MISSING_OR_EXTRA_RECEIPT');
  let priorEntry=ZERO,priorReceipt=ZERO,priorSequence=0,atPin=null;
  const seen=new Set();
  for(let i=0;i<intents.rows.length;i++){
   if(signal?.aborted)return denied('PENDING_ADMISSION_ABORTED');
   const intent=intents.rows[i],row=admissions.rows[i];
   const ordinal=i+1,sequence=integer(intent?.sequence,1);
   const statement=decode(row);
   if(!statement||statement.namespace!==namespace||
    statement.ordinal!==ordinal||sequence===null||
    sequence<=priorSequence||statement.intentSequence!==sequence||
    statement.previousReceiptDigest!==priorReceipt||
    seen.has(intent.nonce)||intent.namespace!==namespace)
    return denied('PENDING_ADMISSION_GAP_OR_REPLAY');
   seen.add(intent.nonce);
   const entry=entryDigest(intent),chain=nextDigest(priorEntry,intent);
   if(!entry||!chain||statement.intentEntryDigest!==entry||
    statement.intentChainDigest!==chain)
    return denied('PENDING_ADMISSION_INTENT_TAMPERED');
   let roots;
   try{roots=await senderRootProvider(namespace,sequence,signal);}
   catch(_){return denied('PENDING_ADMISSION_SENDER_TRUST_UNAVAILABLE');}
   if(!senderValid(intent.handoff,intent.sender_signature,roots?.senderRoot))
    return denied('PENDING_ADMISSION_SENDER_SIGNATURE_INVALID');
   if(!await verifyAdmission(row,witnessRootProvider,signal))
    return denied('PENDING_ADMISSION_WITNESS_SIGNATURE_INVALID');
   priorEntry=chain;priorReceipt=row.receipt_digest;priorSequence=sequence;
   if(ordinal===pinOrdinal)atPin=priorReceipt;
  }
  if(!atPin||atPin!==pin.digest)
   return denied('PENDING_ADMISSION_PINNED_FORK_OR_ROLLBACK');
  return Object.freeze({
   readiness:'ALL_PENDING_INTENTS_ADMITTED_AND_WITNESSED_NON_AUTHORIZING',
   authorization:'DENY',go13:'HOLD',count:intents.rows.length,
   lastSequence:priorSequence,receiptDigest:priorReceipt,
   mayAdvance:false,mayRestore:false,mayReconcile:false,
   maySynchronize:false,mayInstall:false,mayPublish:false,
   findings:Object.freeze([])
  });
 }});
}
module.exports={VERSION,ZERO,SELECT,INSERT,entryDigest,admissionBytes,
 receiptDigest,createPendingAdmissionReceiptWriter,
 createPendingAdmissionContinuityVerifier};
