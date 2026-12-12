'use strict';
// v21.9: read-only constitutional privilege evidence verification. External historical custody
// and trust providers must be independently anchored. No completeness claim.
const old=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v20.8');
const current=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v21.5');
const legacy=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.2');
const modern=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.7');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const SELECT=`SELECT i.challenge,i.database_id,i.registry_id,i.revision,i.head_digest,i.protocol,
 e.challenge AS evidence_challenge,e.protocol AS evidence_protocol,e.report_digest,e.report,
 (i.expires_at>i.issued_at AND i.expires_at<=i.issued_at+interval '10 minutes') AS valid_window,
 CASE WHEN e.challenge IS NULL THEN NULL ELSE e.recorded_at>=i.issued_at AND e.recorded_at<i.expires_at END AS within_window
 FROM palaco_histevidence_attestation.issued i LEFT JOIN palaco_histevidence_attestation.evidence e ON e.challenge=i.challenge
 WHERE i.database_id=$1 AND i.registry_id=$2 ORDER BY i.challenge COLLATE "C" LIMIT 10001`;
const outcome=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createHistoricalConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent historical trust and policy providers required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const q=await readQuery({text:SELECT,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(q?.rows)||q.rowCount!==q.rows.length||q.rows.length>10000)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   let previous='',bytes=0,consumed=0,legacyCount=0,currentCount=0,pending=0;
   // Freeze all observations before invoking any asynchronous trust provider.
   const rows=[];
   for(const source of q.rows){
    const json=JSON.stringify(source);if(typeof json!=='string')return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    const size=Buffer.byteLength(json);bytes+=size;
    if(size>140000||bytes>64*1024*1024)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    rows.push(JSON.parse(json));
   }
   const fields=['challenge','database_id','registry_id','revision','head_digest','protocol','evidence_challenge','evidence_protocol','report_digest','report','valid_window','within_window'];
   for(const r of rows){
    if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||fields.some(k=>!Object.hasOwn(r,k)))return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    if(signal?.aborted)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    const revision=typeof r.revision==='number'?r.revision:typeof r.revision==='string'&&/^[1-9][0-9]{0,4}$/.test(r.revision)?Number(r.revision):NaN;
    if(r.database_id!==databaseId||r.registry_id!==registryId||typeof r.challenge!=='string'||!HEX.test(r.challenge)||r.challenge<=previous||!Number.isSafeInteger(revision)||revision<1||revision>10000||typeof r.head_digest!=='string'||!HEX.test(r.head_digest)||!['20.8','21.5'].includes(r.protocol)||r.valid_window!==true)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE');
    previous=r.challenge;
    const context={databaseId,registryId,revision,headDigest:r.head_digest,challenge:r.challenge,protocol:r.protocol};
    const checkpoint=structuredClone(await historicalCheckpointProvider({...context,signal}));
    if(signal?.aborted||checkpoint?.status!=='HISTORICAL_CHECKPOINT_VERIFIED_PENDING_HUMAN_REVIEW'||checkpoint.databaseId!==databaseId||checkpoint.registryId!==registryId||checkpoint.revision!==revision||checkpoint.headDigest!==r.head_digest)return outcome('HISTORICAL_CHECKPOINT_BLOCKED',{challenge:r.challenge});
    const policy=structuredClone(await protocolPolicyProvider({...context,signal}));
    if(signal?.aborted||policy?.databaseId!==databaseId||policy.registryId!==registryId||policy.challenge!==r.challenge||policy.revision!==revision||policy.headDigest!==r.head_digest||policy.protocol!==r.protocol||policy.historicalAllowed!==true)return outcome('HISTORICAL_PROTOCOL_BLOCKED',{challenge:r.challenge});
    if(r.evidence_challenge===null){
     if([r.evidence_protocol,r.report_digest,r.report,r.within_window].some(v=>v!==null))return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE',{challenge:r.challenge});
     pending++;continue;
    }
    const report=r.report;
    if(r.evidence_challenge!==r.challenge||r.evidence_protocol!==r.protocol||r.within_window!==true||typeof r.report_digest!=='string'||!HEX.test(r.report_digest)||!report||typeof report.keyId!=='string'||!ID.test(report.keyId)||Buffer.byteLength(JSON.stringify(report))>131072)return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE',{challenge:r.challenge});
    if(report.protocol!==r.protocol)return outcome('HISTORICAL_PROTOCOL_BLOCKED',{challenge:r.challenge});
    const verifier=r.protocol==='20.8'?old:current;
    const digest=r.protocol==='20.8'?legacy.reportDigest:modern.reportDigest;
    const root=structuredClone(await historicalAuthorityRootProvider({...context,keyId:report.keyId,signal}));
    if(signal?.aborted||verifier.verifyAttestation({report,...context,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW'||digest(report)!==r.report_digest)return outcome('HISTORICAL_ATTESTATION_BLOCKED',{challenge:r.challenge});
    consumed++;if(r.protocol==='20.8')legacyCount++;else currentCount++;
   }
   return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW',{checked:rows.length,pending,consumed,legacyCount,currentCount});
  }catch(_){return outcome('HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');}
 }});
}
module.exports={SELECT,createHistoricalConstitutionalPrivilegeEvidenceAuditor};
