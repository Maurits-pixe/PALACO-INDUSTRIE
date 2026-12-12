'use strict';
// v11.2: historical evidence reinspection, not proof of archive completeness.
// Trusted adapters must independently supply the current anchor and historical keys.
const {createSuccessionReader,SELECT:CHECKPOINT_SELECT}=require('./attestation-checkpoint-reader-v10.3');
const {verifyAttestation}=require('./attestation-succession-authority-attestation-v10.6');
const {reportDigest}=require('./constitutional-authority-gate-v10.9');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const SELECT=`SELECT i.challenge,i.database_id,i.registry_id,i.revision,i.head_digest,
 e.challenge AS evidence_challenge,e.report_digest,e.report,
 (i.issued_at<=e.recorded_at AND e.recorded_at<i.expires_at
 AND i.expires_at>i.issued_at AND i.expires_at<=i.issued_at+interval '10 minutes') AS within_window
 FROM palaco_constitutional_authority.issued i
 LEFT JOIN palaco_constitutional_authority.evidence e ON e.challenge=i.challenge
 WHERE i.challenge=$1`;
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAuthorityEvidenceAuditor({databaseId,registryId,evidenceQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[evidenceQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent historical trust and read adapters required');
 return Object.freeze({async inspect(challenge,signal){
  try{
   if(signal?.aborted||typeof challenge!=='string'||!HEX.test(challenge))return result('EVIDENCE_UNTRUSTED');
   const r=await evidenceQuery({text:SELECT,values:[challenge],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1)return result('EVIDENCE_UNTRUSTED');
   const row=structuredClone(r.rows[0]);
   if(row.challenge!==challenge||row.evidence_challenge!==challenge||row.database_id!==databaseId||row.registry_id!==registryId||row.within_window!==true||typeof row.head_digest!=='string'||!HEX.test(row.head_digest)||typeof row.report_digest!=='string'||!HEX.test(row.report_digest))return result('EVIDENCE_UNTRUSTED');
   const revision=Number(row.revision);
   if(!Number.isSafeInteger(revision)||revision<1||revision>10000||String(revision)!==String(row.revision))return result('EVIDENCE_UNTRUSTED');
   const report=row.report;
   if(!report||typeof report!=='object'||Array.isArray(report)||Buffer.byteLength(JSON.stringify(report))>131072||typeof report.keyId!=='string'||!ID.test(report.keyId))return result('EVIDENCE_UNTRUSTED');
   const chain=await checkpointQuery({text:CHECKPOINT_SELECT,values:[registryId],signal});
   if(signal?.aborted||!Array.isArray(chain?.rows)||chain.rowCount!==chain.rows.length||chain.rows.length>10000)return result('EVIDENCE_UNTRUSTED');
   const rows=structuredClone(chain.rows);
   const reader=createSuccessionReader({registryId,readQuery:async()=>({rows,rowCount:rows.length}),anchorProvider,rootProvider:witnessRootProvider});
   const head=await reader.inspect(signal);
   if(signal?.aborted||head.status!=='STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW'||revision>head.revision||rows[revision-1]?.entry_digest!==row.head_digest)return result('HISTORICAL_CHECKPOINT_BLOCKED');
   const root=await authorityRootProvider({databaseId,registryId,revision,headDigest:row.head_digest,keyId:report.keyId,signal});
   if(signal?.aborted||verifyAttestation({report,databaseId,registryId,revision,headDigest:row.head_digest,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW'||reportDigest(report)!==row.report_digest)return result('EVIDENCE_UNTRUSTED');
   return result('HISTORICAL_AUTHORITY_EVIDENCE_REVERIFIED_PENDING_HUMAN_REVIEW',{challenge,revision,headDigest:row.head_digest,currentRevision:head.revision,currentHeadDigest:head.headDigest,reportDigest:row.report_digest});
  }catch(_){return result('EVIDENCE_UNTRUSTED');}
 }});
}
module.exports={SELECT,createAuthorityEvidenceAuditor};
