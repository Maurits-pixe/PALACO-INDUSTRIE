'use strict';
// v13.0: distinct custody, issuance and consumption adapters.
// Write adapters must resolve only after durable commit. Independent pins and
// trust roots are deployment obligations; no automatic retry or authorization.
const {randomBytes,createHash,createPublicKey,verify}=require('node:crypto');
const {intentBytes,signedIntentDigest,receiptBytes,verifyRecoveryReceipts}=require('./constitutional-authority-archive-recovery-receipts-v12.7');
const RECORD='SELECT signed_intent_digest,attempt_id FROM palaco_archive_recovery.record_intent($1,$2,$3,$4,$5,$6::bigint,$7::jsonb)';
const ISSUE='SELECT challenge FROM palaco_archive_recovery.issue($1,$2,$3::bigint,$4)';
const CONSUME='SELECT challenge,receipt_digest FROM palaco_archive_recovery.consume($1,$2,$3,$4::jsonb)';
const READ='SELECT i.signed_intent_digest,i.attempt_id,i.intent_digest,i.database_id,i.registry_id,i.revision,i.envelope,c.challenge,c.observed_revision,c.observed_head_digest,(c.issued_at<=clock_timestamp() AND clock_timestamp()<c.expires_at) AS active FROM palaco_archive_recovery.intents i JOIN palaco_archive_recovery.challenges c USING(signed_intent_digest) WHERE c.challenge=$1';
const hex=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
const one=r=>r?.rowCount===1&&Array.isArray(r.rows)&&r.rows.length===1;
function receiptDigest(receipts){
 if(!Array.isArray(receipts)||receipts.length!==2)throw new TypeError('Two receipts required');
 const ordered=receipts.slice().sort((a,b)=>a.observerId<b.observerId?-1:a.observerId>b.observerId?1:0);
 if(ordered[0].observerId===ordered[1].observerId)throw new TypeError('Duplicate observer');
 const parts=ordered.map(r=>{
  if(typeof r.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(r.signature)||Buffer.from(r.signature,'base64').toString('base64')!==r.signature)throw new TypeError('Invalid receipt signature');
  return [receiptBytes(r).toString('base64'),r.signature];
 });
 return createHash('sha256').update(JSON.stringify(['PALACO-RECOVERY-RECEIPT-SET-V13.0',parts,'DENY','HOLD'])).digest('hex');
}
async function verifiedIntent(envelope,provider,signal){
 const bytes=intentBytes(envelope),digest=signedIntentDigest(envelope),p=envelope.checkpoint;
 const root=await provider({databaseId:p.databaseId,registryId:p.registryId,revision:p.revision,identityId:envelope.custodianId,keyId:envelope.keyId,signal});
 if(signal?.aborted||root?.enabled!==true||root.revoked!==false||root.identityId!==envelope.custodianId||root.keyId!==envelope.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)return null;
 const key=createPublicKey(root.publicKeyPem);
 return key.asymmetricKeyType==='ed25519'&&verify(null,bytes,key,Buffer.from(envelope.signature,'base64'))?digest:null;
}
function createRecoveryGateway({databaseId,registryId,recordQuery,issueQuery,consumeQuery,readQuery,custodianRootProvider,observerRootProvider,recoveryAuditor}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[recordQuery,issueQuery,consumeQuery,readQuery,custodianRootProvider,observerRootProvider].some(x=>typeof x!=='function')||typeof recoveryAuditor?.inspect!=='function')throw new TypeError('Separate recovery adapters required');
 const scope=e=>e?.checkpoint?.databaseId===databaseId&&e.checkpoint.registryId===registryId;
 return Object.freeze({
  async recordIntent(envelope,signal){
   try{
    const e=structuredClone(envelope),json=JSON.stringify(e);
    if(signal?.aborted||!scope(e)||Buffer.byteLength(json)>32768)return result('INTENT_BLOCKED');
    const digest=await verifiedIntent(e,custodianRootProvider,signal);
    if(!digest||signal?.aborted)return result('INTENT_BLOCKED');
    const r=await recordQuery({text:RECORD,values:[digest,e.attemptId,e.intentDigest,databaseId,registryId,e.checkpoint.revision,json],signal});
    if(signal?.aborted||!one(r)||r.rows[0].signed_intent_digest!==digest||r.rows[0].attempt_id!==e.attemptId)return result('INTENT_UNCONFIRMED');
    return result('INTENT_RECORDED_PENDING_HUMAN_REVIEW',{signedIntentDigest:digest,attemptId:e.attemptId});
   }catch(_){return result('INTENT_UNCONFIRMED');}
  },
  async issue(envelope,signal){
   try{
    const e=structuredClone(envelope);
    if(signal?.aborted||!scope(e)||Buffer.byteLength(JSON.stringify(e))>32768)return result('CHALLENGE_BLOCKED');
    const digest=await verifiedIntent(e,custodianRootProvider,signal);
    if(!digest||signal?.aborted)return result('CHALLENGE_BLOCKED');
    const a=await recoveryAuditor.inspect(e.intentDigest,signal);
    if(signal?.aborted||a?.status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW'||a.intentDigest!==e.intentDigest||a.revision!==e.checkpoint.revision||!Number.isSafeInteger(a.observedRevision)||a.observedRevision<a.revision||a.observedRevision>10000||!hex(a.observedHeadDigest))return result('CHALLENGE_BLOCKED');
    const challenge=randomBytes(32).toString('hex');
    const r=await issueQuery({text:ISSUE,values:[challenge,digest,a.observedRevision,a.observedHeadDigest],signal});
    if(signal?.aborted||!one(r)||r.rows[0].challenge!==challenge)return result('CHALLENGE_UNCONFIRMED');
    return result('RECOVERY_CHALLENGE_ISSUED',{challenge,signedIntentDigest:digest,observedRevision:a.observedRevision,observedHeadDigest:a.observedHeadDigest});
   }catch(_){return result('CHALLENGE_UNCONFIRMED');}
  },
  async consume({challenge,receipts,expectedSignedIntentDigest}={},signal){
   try{
    if(signal?.aborted||!hex(challenge)||!hex(expectedSignedIntentDigest)||!Array.isArray(receipts)||receipts.length!==2)return result('RECOVERY_BLOCKED');
    const rs=structuredClone(receipts),json=JSON.stringify(rs);
    if(Buffer.byteLength(json)>32768)return result('RECOVERY_BLOCKED');
    const r=await readQuery({text:READ,values:[challenge],signal});
    if(signal?.aborted||!one(r))return result('RECOVERY_BLOCKED');
    const row=structuredClone(r.rows[0]),e=row.envelope;
    if(row.active!==true||row.challenge!==challenge||row.signed_intent_digest!==expectedSignedIntentDigest||!scope(e)||row.database_id!==databaseId||row.registry_id!==registryId||row.attempt_id!==e.attemptId||row.intent_digest!==e.intentDigest||String(row.revision)!==String(e.checkpoint.revision)||signedIntentDigest(e)!==expectedSignedIntentDigest)return result('RECOVERY_BLOCKED');
    const observedRevision=Number(row.observed_revision);
    if(!Number.isSafeInteger(observedRevision)||String(observedRevision)!==String(row.observed_revision))return result('RECOVERY_BLOCKED');
    const expected={databaseId,registryId,revision:e.checkpoint.revision,attemptId:e.attemptId,intentDigest:e.intentDigest,signedIntentDigest:expectedSignedIntentDigest,challenge,observedRevision,observedHeadDigest:row.observed_head_digest};
    const audit=await verifyRecoveryReceipts({envelope:e,expected,receipts:rs,custodianRootProvider,observerRootProvider,recoveryAuditor,signal});
    if(signal?.aborted||audit.status!=='RECOVERY_RECEIPTS_VERIFIED_PENDING_HUMAN_REVIEW')return result('RECOVERY_BLOCKED');
    const digest=receiptDigest(rs);
    const saved=await consumeQuery({text:CONSUME,values:[challenge,expectedSignedIntentDigest,digest,json],signal});
    if(signal?.aborted||!one(saved)||saved.rows[0].challenge!==challenge||saved.rows[0].receipt_digest!==digest)return result('RECOVERY_CONSUMPTION_UNCONFIRMED');
    return result('RECOVERY_RECEIPTS_RECORDED_PENDING_HUMAN_REVIEW',{challenge,receiptDigest:digest,signedIntentDigest:expectedSignedIntentDigest});
   }catch(_){return result('RECOVERY_CONSUMPTION_UNCONFIRMED');}
  }
 });
}
module.exports={RECORD,ISSUE,CONSUME,READ,receiptDigest,createRecoveryGateway};
