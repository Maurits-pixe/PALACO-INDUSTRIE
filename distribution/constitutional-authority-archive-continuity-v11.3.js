'use strict';
// v11.3: single-statement authority archive read, one verified checkpoint history.
// Completeness against privileged deletion requires an external archive anchor.
const {createSuccessionReader,SELECT:CHECKPOINT_SELECT}=require('./attestation-checkpoint-reader-v10.3');
const {verifyAttestation}=require('./attestation-succession-authority-attestation-v10.6');
const {reportDigest}=require('./constitutional-authority-gate-v10.9');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const SELECT=`WITH keys AS (
 SELECT challenge FROM palaco_constitutional_authority.issued
 UNION SELECT challenge FROM palaco_constitutional_authority.evidence
)
SELECT k.challenge,i.challenge AS issued_challenge,i.database_id,i.registry_id,i.revision,i.head_digest,
 to_char(i.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS issued_at,
 to_char(i.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS expires_at,
 e.challenge AS evidence_challenge,e.report_digest,e.report,
 to_char(e.recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS recorded_at,
 (i.expires_at>i.issued_at AND i.expires_at<=i.issued_at+interval '10 minutes') AS valid_window,
 (i.issued_at<=e.recorded_at AND e.recorded_at<i.expires_at) AS within_window
 FROM keys k LEFT JOIN palaco_constitutional_authority.issued i ON i.challenge=k.challenge
 LEFT JOIN palaco_constitutional_authority.evidence e ON e.challenge=k.challenge
 ORDER BY k.challenge COLLATE "C" LIMIT 10001`;
const outcome=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAuthorityArchiveAuditor({databaseId,registryId,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent archive and trust adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return outcome('ARCHIVE_UNTRUSTED');
   const a=await archiveQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(a?.rows)||a.rowCount!==a.rows.length||a.rows.length>10000)return outcome('ARCHIVE_UNTRUSTED');
   const rows=structuredClone(a.rows);
   let bytes=0,last='',consumed=0;
   for(const row of rows){
    if(!row||typeof row.challenge!=='string'||!HEX.test(row.challenge)||row.challenge<=last)return outcome('ARCHIVE_UNTRUSTED');
    last=row.challenge;bytes+=Buffer.byteLength(JSON.stringify(row));
    if(bytes>64*1024*1024)return outcome('ARCHIVE_UNTRUSTED');
   }
   const c=await checkpointQuery({text:CHECKPOINT_SELECT,values:[registryId],signal});
   if(signal?.aborted||!Array.isArray(c?.rows)||c.rowCount!==c.rows.length||c.rows.length>10000)return outcome('ARCHIVE_UNTRUSTED');
   const chain=structuredClone(c.rows);
   const head=await createSuccessionReader({registryId,readQuery:async()=>({rows:chain,rowCount:chain.length}),anchorProvider,rootProvider:witnessRootProvider}).inspect(signal);
   if(signal?.aborted||head.status!=='STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return outcome('ARCHIVE_CHECKPOINT_BLOCKED');
   const findings=[];
   for(const row of rows){
    if(signal?.aborted)return outcome('ARCHIVE_UNTRUSTED');
    const fail=reason=>findings.push(Object.freeze({challenge:row.challenge,reason}));
    const revision=Number(row.revision);
    if(row.issued_challenge!==row.challenge||row.database_id!==databaseId||row.registry_id!==registryId||row.valid_window!==true||!Number.isSafeInteger(revision)||revision<1||revision>head.revision||String(revision)!==String(row.revision)||typeof row.head_digest!=='string'||!HEX.test(row.head_digest)||chain[revision-1]?.entry_digest!==row.head_digest){fail('ISSUANCE_OR_CHECKPOINT_MISMATCH');continue;}
    if(row.evidence_challenge===null){
     if([row.report_digest,row.report,row.recorded_at,row.within_window].some(v=>v!==null))fail('INCONSISTENT_PENDING_CHALLENGE');
     continue;
    }
    consumed++;
    const report=row.report;
    if(row.evidence_challenge!==row.challenge||row.within_window!==true||typeof row.report_digest!=='string'||!HEX.test(row.report_digest)||!report||typeof report!=='object'||Array.isArray(report)||Buffer.byteLength(JSON.stringify(report))>131072||typeof report.keyId!=='string'||!ID.test(report.keyId)){fail('EVIDENCE_STRUCTURE_MISMATCH');continue;}
    const root=await authorityRootProvider({databaseId,registryId,revision,headDigest:row.head_digest,keyId:report.keyId,signal});
    if(signal?.aborted)return outcome('ARCHIVE_UNTRUSTED');
    try{
     if(verifyAttestation({report,databaseId,registryId,revision,headDigest:row.head_digest,challenge:row.challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW'||reportDigest(report)!==row.report_digest)fail('EVIDENCE_UNTRUSTED');
    }catch(_){fail('EVIDENCE_UNTRUSTED');}
   }
   return outcome(findings.length?'ARCHIVE_DIVERGENCE':'ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{checked:rows.length,consumed,currentRevision:head.revision,currentHeadDigest:head.headDigest,findings:Object.freeze(findings)});
  }catch(_){return outcome('ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={SELECT,createAuthorityArchiveAuditor};
