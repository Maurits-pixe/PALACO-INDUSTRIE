'use strict';
// v8.8: adapters require committed single-statement queries and independently trusted roots.
const {randomBytes,createHash}=require('node:crypto');
const {attestationBytes,verifyAttestation}=require('./forensic-succession-attestation-v8.6');
const ISSUE="SELECT challenge,database_id FROM palaco_attestation_challenge.issue($1,$2)";
const CONSUME="SELECT challenge,database_id,report_digest FROM palaco_attestation_challenge.consume($1,$2,$3)";
const validId=x=>typeof x==='string'&&/^[A-Za-z0-9._-]{1,128}$/.test(x);
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAttestationGate({issueQuery,consumeQuery,rootProvider}={}){
 if(typeof issueQuery!=='function'||typeof consumeQuery!=='function'||typeof rootProvider!=='function')throw new TypeError('Separate trusted adapters required');
 return Object.freeze({async issue(databaseId,signal){
  try{
   if(signal?.aborted||!validId(databaseId))return result('ISSUE_UNCONFIRMED');
   const challenge=randomBytes(32).toString('hex');
   const r=await issueQuery({text:ISSUE,values:[challenge,databaseId],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||r.rows[0].challenge!==challenge||r.rows[0].database_id!==databaseId)return result('ISSUE_UNCONFIRMED');
   return result('CHALLENGE_ISSUED',{challenge,databaseId});
  }catch(_){return result('ISSUE_UNCONFIRMED');}
 },async consume({report,databaseId,challenge,signal}={}){
  try{
   if(signal?.aborted||!validId(databaseId)||typeof challenge!=='string'||!/^[a-f0-9]{64}$/.test(challenge))return result('CONSUMPTION_UNCONFIRMED');
   const evidence=JSON.parse(JSON.stringify(report));
   const root=await rootProvider(databaseId,evidence.keyId,signal);
   if(signal?.aborted||verifyAttestation({report:evidence,databaseId,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW')return result('ATTESTATION_BLOCKED');
   const digest=createHash('sha256').update('PALACO-ATTESTATION-RECEIPT-V8.8\n').update(attestationBytes(evidence)).update(Buffer.from(evidence.signature,'base64')).digest('hex');
   const r=await consumeQuery({text:CONSUME,values:[challenge,databaseId,digest],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||r.rows[0].challenge!==challenge||r.rows[0].database_id!==databaseId||r.rows[0].report_digest!==digest)return result('CONSUMPTION_UNCONFIRMED');
   return result('ATTESTATION_RECORDED_PENDING_HUMAN_REVIEW',{challenge,databaseId,reportDigest:digest});
  }catch(_){return result('CONSUMPTION_UNCONFIRMED');}
 }});
}
module.exports={ISSUE,CONSUME,createAttestationGate};
