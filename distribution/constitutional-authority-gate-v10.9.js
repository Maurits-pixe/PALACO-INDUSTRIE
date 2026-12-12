'use strict';
// v10.9: trusted application gate. Query adapters must resolve only after durable commit.
const {randomBytes,createHash}=require('node:crypto');
const {createSuccessionReader}=require('./attestation-checkpoint-reader-v10.3');
const {attestationBytes,verifyAttestation}=require('./attestation-succession-authority-attestation-v10.6');
const ISSUE='SELECT challenge FROM palaco_constitutional_authority.issue($1,$2,$3,$4::bigint,$5)';
const CONSUME='SELECT challenge,report_digest FROM palaco_constitutional_authority.consume($1,$2,$3::jsonb)';
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function reportDigest(report){
 const bytes=attestationBytes(report);
 if(!bytes||typeof report.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(report.signature))throw new TypeError('Invalid attestation envelope');
 return createHash('sha256').update('PALACO-CONSTITUTIONAL-AUTHORITY-RECEIPT-V10.9\n').update(bytes).update(Buffer.from(report.signature,'base64')).digest('hex');
}
function createAuthorityGate({databaseId,registryId,readQuery,anchorProvider,witnessRootProvider,authorityRootProvider,issueQuery,consumeQuery}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,anchorProvider,witnessRootProvider,authorityRootProvider,issueQuery,consumeQuery].some(x=>typeof x!=='function'))throw new TypeError('Independent checkpoint, trust and durable query adapters required');
 const reader=createSuccessionReader({registryId,readQuery,anchorProvider,rootProvider:witnessRootProvider});
 return Object.freeze({async issue(signal){
  try{
   if(signal?.aborted)return result('ISSUE_UNCONFIRMED');
   const head=await reader.inspect(signal);
   if(signal?.aborted||head.status!=='STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('CHECKPOINT_BLOCKED');
   const challenge=randomBytes(32).toString('hex');
   const r=await issueQuery({text:ISSUE,values:[challenge,databaseId,registryId,head.revision,head.headDigest],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||r.rows[0].challenge!==challenge)return result('ISSUE_UNCONFIRMED');
   return result('CHALLENGE_ISSUED',{challenge,databaseId,registryId,revision:head.revision,headDigest:head.headDigest});
  }catch(_){return result('ISSUE_UNCONFIRMED');}
 },async consume({challenge,report,signal}={}){
  try{
   if(signal?.aborted||typeof challenge!=='string'||!HEX.test(challenge))return result('ATTESTATION_BLOCKED');
   const json=JSON.stringify(report);
   if(typeof json!=='string'||Buffer.byteLength(json)>131072)return result('ATTESTATION_BLOCKED');
   const evidence=JSON.parse(json);
   const head=await reader.inspect(signal);
   if(signal?.aborted||head.status!=='STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('CHECKPOINT_BLOCKED');
   if(typeof evidence?.keyId!=='string'||!ID.test(evidence.keyId))return result('ATTESTATION_BLOCKED');
   const root=await authorityRootProvider({databaseId,registryId,revision:head.revision,headDigest:head.headDigest,keyId:evidence.keyId,signal});
   if(signal?.aborted||verifyAttestation({report:evidence,databaseId,registryId,revision:head.revision,headDigest:head.headDigest,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW')return result('ATTESTATION_BLOCKED');
   const digest=reportDigest(evidence);
   const r=await consumeQuery({text:CONSUME,values:[challenge,digest,json],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||r.rows[0].challenge!==challenge||r.rows[0].report_digest!==digest)return result('CONSUMPTION_UNCONFIRMED');
   return result('AUTHORITY_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW',{challenge,reportDigest:digest,revision:head.revision,headDigest:head.headDigest});
  }catch(_){return result('CONSUMPTION_UNCONFIRMED');}
 }});
}
module.exports={ISSUE,CONSUME,reportDigest,createAuthorityGate};
