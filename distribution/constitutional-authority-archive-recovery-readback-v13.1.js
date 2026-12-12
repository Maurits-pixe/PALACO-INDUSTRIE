'use strict';
// v13.1: forensic readback of immutable recovery evidence. Historical receipt
// verification uses an independently anchored historical recovery observation,
// not the current head. No write or authorization capability.
const {createPublicKey,verify}=require('node:crypto');
const {entryDigest}=require('./constitutional-authority-archive-succession-v11.5');
const {intentBytes,signedIntentDigest,verifyRecoveryReceipts}=require('./constitutional-authority-archive-recovery-receipts-v12.7');
const {receiptDigest}=require('./constitutional-authority-archive-recovery-gateway-v13.0');
const SELECT=`WITH ids AS (
 SELECT signed_intent_digest FROM palaco_archive_recovery.intents
 UNION SELECT signed_intent_digest FROM palaco_archive_recovery.challenges
 UNION SELECT signed_intent_digest FROM palaco_archive_recovery.receipts
), links AS (
 SELECT challenge,signed_intent_digest FROM palaco_archive_recovery.challenges
 UNION SELECT challenge,signed_intent_digest FROM palaco_archive_recovery.receipts
)
SELECT k.signed_intent_digest,i.signed_intent_digest AS intent_key,i.attempt_id,i.intent_digest,i.database_id,i.registry_id,i.revision,i.envelope,
 l.challenge,c.challenge AS challenge_key,c.signed_intent_digest AS challenge_intent,c.observed_revision,c.observed_head_digest,
 (c.issued_at>=i.recorded_at AND c.expires_at>c.issued_at AND c.expires_at<=c.issued_at+interval '10 minutes') AS valid_window,
 e.challenge AS receipt_key,e.signed_intent_digest AS receipt_intent,e.receipt_digest,e.receipts,
 (e.recorded_at>=c.issued_at AND e.recorded_at<c.expires_at) AS within_window
 FROM ids k LEFT JOIN palaco_archive_recovery.intents i USING(signed_intent_digest)
 LEFT JOIN links l ON l.signed_intent_digest=k.signed_intent_digest
 LEFT JOIN palaco_archive_recovery.challenges c ON c.challenge=l.challenge
 LEFT JOIN palaco_archive_recovery.receipts e ON e.challenge=l.challenge
 ORDER BY k.signed_intent_digest COLLATE "C",l.challenge COLLATE "C" NULLS FIRST LIMIT 10001`;
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const hex=x=>typeof x==='string'&&HEX.test(x);
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
async function validIntent(e,rootProvider,signal){
 const bytes=intentBytes(e),p=e.checkpoint;
 signedIntentDigest(e);
 const root=await rootProvider({databaseId:p.databaseId,registryId:p.registryId,revision:p.revision,identityId:e.custodianId,keyId:e.keyId,signal});
 if(signal?.aborted||root?.enabled!==true||root.revoked!==false||root.identityId!==e.custodianId||root.keyId!==e.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)return false;
 const key=createPublicKey(root.publicKeyPem);
 return key.asymmetricKeyType==='ed25519'&&verify(null,bytes,key,Buffer.from(e.signature,'base64'));
}
function createRecoveryRegistryAuditor({databaseId,registryId,readQuery,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[readQuery,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent historical trust and read adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('RECOVERY_REGISTRY_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('RECOVERY_REGISTRY_UNTRUSTED');
   const rows=structuredClone(r.rows),intents=new Map(),attempts=new Set(),challenges=new Set(),findings=[];
   let last='',total=0,consumed=0;
   for(const row of rows){
    if(signal?.aborted)return result('RECOVERY_REGISTRY_UNTRUSTED');
    total+=Buffer.byteLength(JSON.stringify(row));
    if(total>64*1024*1024)return result('RECOVERY_REGISTRY_UNTRUSTED');
    const k=row.signed_intent_digest,c=row.challenge,e=row.envelope,p=e?.checkpoint;
    const order=k+':'+(c??'');
    if(!hex(k)||(c!==null&&!hex(c))||order<=last)return result('RECOVERY_REGISTRY_UNTRUSTED');
    last=order;
    const fail=reason=>findings.push(Object.freeze({signedIntentDigest:k,challenge:c,reason}));
    if(row.intent_key!==k||row.database_id!==databaseId||row.registry_id!==registryId||p?.databaseId!==databaseId||p.registryId!==registryId||String(row.revision)!==String(p.revision)||row.attempt_id!==e.attemptId||row.intent_digest!==e.intentDigest||Buffer.byteLength(JSON.stringify(e))>32768){fail('INTENT_LINKAGE_MISMATCH');continue;}
    try{
     if(signedIntentDigest(e)!==k){fail('INTENT_DIGEST_MISMATCH');continue;}
     if(!intents.has(k)){
      if(attempts.has(e.attemptId)){fail('DUPLICATE_ATTEMPT');continue;}
      if(!await validIntent(e,custodianRootProvider,signal)){fail('INTENT_SIGNATURE_UNTRUSTED');continue;}
      attempts.add(e.attemptId);intents.set(k,e.attemptId);
     }
     if(c===null){
      if([row.challenge_key,row.challenge_intent,row.observed_revision,row.observed_head_digest,row.valid_window,row.receipt_key,row.receipt_intent,row.receipt_digest,row.receipts,row.within_window].some(v=>v!==null))fail('UNLINKED_CHALLENGE_FIELDS');
      continue;
     }
     if(challenges.has(c)){fail('DUPLICATE_CHALLENGE');continue;}
     challenges.add(c);
     const rev=Number(row.observed_revision);
     if(row.challenge_key!==c||row.challenge_intent!==k||row.valid_window!==true||!Number.isSafeInteger(rev)||String(rev)!==String(row.observed_revision)||rev<p.revision||rev>10000||!hex(row.observed_head_digest)){fail('CHALLENGE_LINKAGE_MISMATCH');continue;}
     if(row.receipt_key===null){
      if([row.receipt_intent,row.receipt_digest,row.receipts,row.within_window].some(v=>v!==null))fail('UNLINKED_RECEIPT_FIELDS');
      continue;
     }
     if(row.receipt_key!==c||row.receipt_intent!==k||row.within_window!==true||!hex(row.receipt_digest)||!Array.isArray(row.receipts)||row.receipts.length!==2||Buffer.byteLength(JSON.stringify(row.receipts))>32768||receiptDigest(row.receipts)!==row.receipt_digest){fail('RECEIPT_LINKAGE_MISMATCH');continue;}
     const expected={databaseId,registryId,revision:p.revision,attemptId:e.attemptId,intentDigest:e.intentDigest,signedIntentDigest:k,challenge:c,observedRevision:rev,observedHeadDigest:row.observed_head_digest};
     const historical=await historicalRecoveryAuditorProvider({...expected,entryDigest:entryDigest(p),signal});
     const a=await verifyRecoveryReceipts({envelope:e,expected,receipts:row.receipts,custodianRootProvider,observerRootProvider,recoveryAuditor:historical,signal});
     if(a.status!=='RECOVERY_RECEIPTS_VERIFIED_PENDING_HUMAN_REVIEW'){fail('HISTORICAL_RECEIPTS_UNTRUSTED');continue;}
     consumed++;
    }catch(_){fail('RECOVERY_EVIDENCE_UNTRUSTED');}
   }
   if(signal?.aborted)return result('RECOVERY_REGISTRY_UNTRUSTED');
   return result(findings.length?'RECOVERY_REGISTRY_DIVERGENCE':'RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW',{checked:rows.length,intents:intents.size,challenges:challenges.size,consumed,findings:Object.freeze(findings)});
  }catch(_){return result('RECOVERY_REGISTRY_UNTRUSTED');}
 }});
}
module.exports={SELECT,createRecoveryRegistryAuditor};
