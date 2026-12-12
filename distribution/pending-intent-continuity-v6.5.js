'use strict';
// v6.5 independent signed witness for the WHOLE pending-intent history.
// Fully read-only. No signing keys, production authority or auto-repair.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {handoffBytes,handoffDigest,denied}=require('./signed-audit-checkpoint-transfer-v6.3');
const {senderValid,INTENTS}=require('./audit-transfer-pending-v6.4');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const B64=/^[A-Za-z0-9+/]{86}==$/;
const ZERO='0'.repeat(64),MAX=10000;
const VERSION='palaco.distribution.pending-intent-witness.v1';
const WITNESS=[
 'SELECT namespace,checkpoint_number,intent_count,last_sequence,',
 'intent_chain_digest,witness_id,key_id,observed_at_ms,signature',
 'FROM palaco_pending_intent_witness.checkpoints',
 'WHERE namespace=$1 ORDER BY checkpoint_number DESC LIMIT 1'
].join('\n');
function integer(value,min){
 const n=Number(value);
 return /^(0|[1-9][0-9]*)$/.test(String(value))&&
  Number.isSafeInteger(n)&&n>=min?n:null;
}
function canonicalRow(row){
 const h=row?.handoff,s=row?.sender_signature;
 const seq=integer(row?.sequence,1),issued=integer(row?.issued_at_ms,0);
 const due=integer(row?.due_at_ms,1);
 if(!row||!h||!s||!NS.test(row.namespace||'')||
  seq===null||issued===null||due===null||
  h.namespace!==row.namespace||h.sequence!==seq||
  h.issuedAtMs!==issued||due<=issued||due>h.expiresAtMs||
  row.digest!==h.digest||row.nonce!==h.nonce||
  row.handoff_digest!==handoffDigest(h)||
  !ID.test(s.keyId||'')||s.algorithm!=='Ed25519'||
  !B64.test(s.signature||'')||
  Buffer.from(s.signature,'base64').toString('base64')!==s.signature||
  !handoffBytes(h))return null;
 return Buffer.from(['PALACO-PENDING-INTENT-ENTRY-V6.5',row.namespace,
  String(seq),row.digest,row.handoff_digest,row.nonce,
  String(issued),String(due),s.keyId,s.signature,''].join('\n'));
}
function nextDigest(previous,row){
 const bytes=canonicalRow(row);
 if(!bytes||!HEX.test(previous||''))return null;
 return createHash('sha256').update(Buffer.concat([
  Buffer.from('PALACO-PENDING-INTENT-CHAIN-V6.5\n'),
  Buffer.from(previous,'hex'),bytes
 ])).digest('hex');
}
function witnessBytes(c){
 if(!c||c.schemaVersion!==VERSION||!NS.test(c.namespace||'')||
  !Number.isSafeInteger(c.checkpointNumber)||c.checkpointNumber<1||
  !Number.isSafeInteger(c.intentCount)||c.intentCount<1||
  !Number.isSafeInteger(c.lastSequence)||c.lastSequence<1||
  !HEX.test(c.intentChainDigest||'')||!ID.test(c.witnessId||'')||
  !Number.isSafeInteger(c.observedAtMs)||c.observedAtMs<0||
  c.authorization!=='DENY'||c.go13!=='HOLD'||
  c.purpose!=='INDEPENDENT_PENDING_INTENT_OBSERVATION_NO_AUTHORITY')
  return null;
 return Buffer.from(['PALACO-PENDING-INTENT-WITNESS-V6.5',VERSION,
  c.namespace,String(c.checkpointNumber),String(c.intentCount),
  String(c.lastSequence),c.intentChainDigest,c.witnessId,
  String(c.observedAtMs),c.authorization,c.go13,c.purpose,''].join('\n'));
}
function createPendingIntentContinuityVerifier({
 namespace,intentQuery,witnessQuery,trustRootsProvider,
 witnessRootProvider,pinnedHeadProvider
}={}){
 if(!NS.test(namespace||'')||typeof intentQuery!=='function'||
  typeof witnessQuery!=='function'||intentQuery===witnessQuery||
  typeof trustRootsProvider!=='function'||typeof witnessRootProvider!=='function'||
  typeof pinnedHeadProvider!=='function')
  throw new TypeError('Separate durable intent, witness, signer roots and pin required');
 return Object.freeze({namespace,
  async inspect(signal){
   if(signal?.aborted)return denied('PENDING_WITNESS_ABORTED');
   let intents,response,pin;
   try{
    [intents,response,pin]=await Promise.all([
     intentQuery({text:INTENTS,values:[namespace],signal}),
     witnessQuery({text:WITNESS,values:[namespace],signal}),
     pinnedHeadProvider(namespace,signal)
    ]);
   }catch(_){return denied('PENDING_WITNESS_SOURCE_UNAVAILABLE');}
   if(signal?.aborted)return denied('PENDING_WITNESS_ABORTED');
   if(!intents||!Array.isArray(intents.rows)||
    intents.rowCount!==intents.rows.length||intents.rows.length<1||
    intents.rows.length>MAX)
    return denied('PENDING_WITNESS_INTENTS_MISSING');
   const row=response?.rowCount===1&&response.rows?.length===1?
    response.rows[0]:null;
   const count=integer(row?.intent_count,1),seq=integer(row?.last_sequence,1);
   const number=integer(row?.checkpoint_number,1);
   const at=integer(row?.observed_at_ms,0);
   const pinnedCount=integer(pin?.count,1),pinnedSeq=integer(pin?.sequence,1);
   if(!row||row.namespace!==namespace||count===null||seq===null||
    number===null||at===null||!HEX.test(row.intent_chain_digest||'')||
    !ID.test(row.witness_id||'')||!ID.test(row.key_id||'')||
    !B64.test(row.signature||'')||pinnedCount===null||
    pinnedSeq===null||!HEX.test(pin.digest||''))
    return denied('PENDING_WITNESS_CHECKPOINT_OR_PIN_MISSING');
   if(intents.rows.length!==count||count<pinnedCount)
    return denied('PENDING_WITNESS_COUNT_ROLLBACK');
   let digest=ZERO,prefix=null,lastSeq=0;
   const seen=new Set();
   for(let i=0;i<intents.rows.length;i++){
    if(signal?.aborted)return denied('PENDING_WITNESS_ABORTED');
    const intent=intents.rows[i];
    const n=integer(intent?.sequence,1);
    if(intent?.namespace!==namespace||n===null||n<=lastSeq||
     seen.has(intent.nonce))return denied('PENDING_WITNESS_ORDER_OR_NONCE');
    const next=nextDigest(digest,intent);
    if(!next)return denied('PENDING_WITNESS_TAMPERED_INTENT');
    let roots;
    try{roots=await trustRootsProvider(namespace,n,signal);}
    catch(_){return denied('PENDING_WITNESS_SENDER_ROOT_UNAVAILABLE');}
    if(!senderValid(intent.handoff,intent.sender_signature,roots?.senderRoot))
     return denied('PENDING_WITNESS_SENDER_SIGNATURE_INVALID');
    digest=next;lastSeq=n;seen.add(intent.nonce);
    if(i+1===pinnedCount)prefix={sequence:n,digest};
   }
   if(!prefix||prefix.sequence!==pinnedSeq||prefix.digest!==pin.digest)
    return denied('PENDING_WITNESS_PINNED_HISTORY_FORK');
   if(lastSeq!==seq||digest!==row.intent_chain_digest)
    return denied('PENDING_WITNESS_CHECKPOINT_MISMATCH');
   const checkpoint={schemaVersion:VERSION,namespace,
    checkpointNumber:number,intentCount:count,lastSequence:seq,
    intentChainDigest:digest,witnessId:row.witness_id,observedAtMs:at,
    authorization:'DENY',go13:'HOLD',
    purpose:'INDEPENDENT_PENDING_INTENT_OBSERVATION_NO_AUTHORITY'};
   let root;
   try{root=await witnessRootProvider(namespace,row.witness_id,row.key_id,signal);}
   catch(_){return denied('PENDING_WITNESS_TRUST_UNAVAILABLE');}
   if(!root||root.witnessId!==row.witness_id||root.keyId!==row.key_id||
    root.enabled!==true||root.revoked!==false||
    typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
    Buffer.from(row.signature,'base64').toString('base64')!==row.signature)
    return denied('PENDING_WITNESS_ROOT_INVALID');
   try{
    const key=createPublicKey(root.publicKeyPem);
    if(key.asymmetricKeyType!=='ed25519'||
     !verify(null,witnessBytes(checkpoint),key,
      Buffer.from(row.signature,'base64')))
     return denied('PENDING_WITNESS_SIGNATURE_INVALID');
   }catch(_){return denied('PENDING_WITNESS_SIGNATURE_INVALID');}
   return Object.freeze({
    readiness:'PENDING_INTENT_HISTORY_WITNESSED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',
    count,sequence:seq,digest,
    mayAdvance:false,mayRestore:false,mayReconcile:false,
    maySynchronize:false,mayInstall:false,mayPublish:false,
    findings:Object.freeze([])
   });
  }
 });
}
module.exports={ZERO,VERSION,WITNESS,canonicalRow,nextDigest,witnessBytes,
 createPendingIntentContinuityVerifier};
