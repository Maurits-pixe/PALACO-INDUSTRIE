'use strict';
// v9.3 archive-aware adapter. v8.8 remains solely for historical compatibility tests.
// Query adapters must resolve only after durable commit.
const {createAttestationGate:legacy,ISSUE}=require('./attestation-consumption-gate-v8.8');
const {verifyAttestation}=require('./forensic-succession-attestation-v8.6');
const {reportDigest}=require('./attestation-evidence-reverification-v9.2');
const CONSUME="SELECT challenge,database_id,report_digest FROM palaco_attestation_challenge.consume_with_evidence($1,$2,$3,$4::jsonb)";
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createArchivedAttestationGate({issueQuery,consumeQuery,rootProvider}={}){
 const issuer=legacy({issueQuery,consumeQuery,rootProvider});
 return Object.freeze({issue:issuer.issue,async consume({report,databaseId,challenge,signal}={}){
  try{
   if(signal?.aborted)return result('CONSUMPTION_UNCONFIRMED');
   const json=JSON.stringify(report);
   if(typeof json!=='string'||Buffer.byteLength(json)>131072)return result('ATTESTATION_BLOCKED');
   const evidence=JSON.parse(json);
   const root=await rootProvider(databaseId,evidence.keyId,signal);
   if(signal?.aborted||verifyAttestation({report:evidence,databaseId,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW')return result('ATTESTATION_BLOCKED');
   const digest=reportDigest(evidence);
   const r=await consumeQuery({text:CONSUME,values:[challenge,databaseId,digest,json],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||r.rows[0].challenge!==challenge||r.rows[0].database_id!==databaseId||r.rows[0].report_digest!==digest)return result('CONSUMPTION_UNCONFIRMED');
   return result('ATTESTATION_RECORDED_PENDING_HUMAN_REVIEW',{challenge,databaseId,reportDigest:digest});
  }catch(_){return result('CONSUMPTION_UNCONFIRMED');}
 }});
}
module.exports={ISSUE,CONSUME,createArchivedAttestationGate};
