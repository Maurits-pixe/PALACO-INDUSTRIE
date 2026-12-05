'use strict';
// v9.5: bounded, single-statement archive audit; no external completeness anchor yet.
const {reverifyEvidence}=require('./attestation-evidence-reverification-v9.2');
const SELECT=`WITH keys AS (
 SELECT challenge FROM palaco_attestation_challenge.issued
 UNION SELECT challenge FROM palaco_attestation_challenge.receipts
 UNION SELECT challenge FROM palaco_attestation_challenge.evidence
)
SELECT k.challenge,i.challenge AS issued_challenge,i.database_id AS issued_database_id,
 i.issued_at::text AS issued_at,i.expires_at::text AS expires_at,
 r.challenge AS receipt_challenge,r.database_id,r.report_digest,r.recorded_at::text AS recorded_at,
 e.challenge AS evidence_challenge,e.report,
 (i.issued_at<=r.recorded_at AND r.recorded_at<i.expires_at) AS within_window
 FROM keys k
 LEFT JOIN palaco_attestation_challenge.issued i ON i.challenge=k.challenge
 LEFT JOIN palaco_attestation_challenge.receipts r ON r.challenge=k.challenge
 LEFT JOIN palaco_attestation_challenge.evidence e ON e.challenge=k.challenge
 ORDER BY k.challenge COLLATE "C" LIMIT 10001`;
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const result=(status,checked=0,consumed=0,findings=[])=>Object.freeze({status,checked,consumed,findings:Object.freeze(findings),authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAttestationArchiveAuditor({readQuery,rootProvider}={}){
 if(typeof readQuery!=='function'||typeof rootProvider!=='function')throw new TypeError('Independent read and trust adapters required');
 return Object.freeze({async audit(signal){
  try{
   if(signal?.aborted)return result('ARCHIVE_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('ARCHIVE_UNTRUSTED');
   const rows=structuredClone(r.rows),findings=[];
   let last='',checked=0,consumed=0;
   for(const row of rows){
    if(signal?.aborted)return result('ARCHIVE_UNTRUSTED');
    if(!row||typeof row.challenge!=='string'||!HEX.test(row.challenge)||row.challenge<=last)return result('ARCHIVE_UNTRUSTED');
    const ch=row.challenge;last=ch;checked++;
    const fail=reason=>findings.push(Object.freeze({challenge:ch,reason}));
    if(row.issued_challenge!==ch||typeof row.issued_database_id!=='string'||!ID.test(row.issued_database_id)||
      typeof row.issued_at!=='string'||typeof row.expires_at!=='string'||!Number.isFinite(Date.parse(row.issued_at))||!Number.isFinite(Date.parse(row.expires_at))||Date.parse(row.expires_at)<=Date.parse(row.issued_at)){
     fail('ISSUANCE_MISSING_OR_INVALID');continue;
    }
    if(row.receipt_challenge===null&&row.evidence_challenge===null){
     if([row.database_id,row.report_digest,row.recorded_at,row.report,row.within_window].some(v=>v!==null))fail('UNCONSUMED_ROW_INCONSISTENT');
     continue;
    }
    if(row.receipt_challenge!==ch||row.evidence_challenge!==ch||row.database_id!==row.issued_database_id||
      typeof row.report_digest!=='string'||!HEX.test(row.report_digest)||row.within_window!==true||
      typeof row.recorded_at!=='string'||!Number.isFinite(Date.parse(row.recorded_at))||
      !row.report||typeof row.report!=='object'||Array.isArray(row.report)){
     fail('RECEIPT_OR_EVIDENCE_INCONSISTENT');continue;
    }
    consumed++;
    if(Buffer.byteLength(JSON.stringify(row.report))>131072){fail('REPORT_TOO_LARGE');continue;}
    const root=await rootProvider(row.database_id,row.report.keyId,signal);
    if(signal?.aborted)return result('ARCHIVE_UNTRUSTED');
    if(reverifyEvidence({report:row.report,receipt:row,databaseId:row.database_id,challenge:ch,root}).status!=='EVIDENCE_REVERIFIED_PENDING_HUMAN_REVIEW')fail('EVIDENCE_UNTRUSTED');
   }
   return result(findings.length?'ARCHIVE_DIVERGENCE':'ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',checked,consumed,findings);
  }catch(_){return result('ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={SELECT,createAttestationArchiveAuditor};
