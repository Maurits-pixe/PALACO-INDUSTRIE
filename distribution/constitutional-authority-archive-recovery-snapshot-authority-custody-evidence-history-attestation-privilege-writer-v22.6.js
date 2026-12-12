'use strict';
// v22.6: verified constitutional privilege evidence custody append.
// The independent pin must identify the proposed head. The append adapter must
// resolve only after durable commit. Capture integrity does not imply live freshness.
const {SELECT,snapshot}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-anchor-v22.0');
const {entryDigest}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-succession-v22.1');
const {createIntegratedConstitutionalPrivilegeEvidenceAuditor}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-integrated-v22.2');
const INSERT='SELECT revision,entry_digest FROM palaco_privilege_evidence_custody.append_checkpoint($1,$2,$3::bigint,$4,$5,$6,$7::integer,$8::integer,$9::integer,$10::integer,$11::integer,$12::jsonb,$13::jsonb)';
const SELECT_STORED='SELECT revision,entry_digest,snapshot_digest,snapshot_rows FROM palaco_privilege_evidence_custody.checkpoints WHERE database_id=$1 AND registry_id=$2 AND revision=$3::bigint';
const counts=['count','pending','consumed','legacyCount','currentCount'];
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
const one=q=>q?.rowCount===1&&Array.isArray(q.rows)&&q.rows.length===1;
function copyBounded(rows,limit,perItem,budget){
 if(!Array.isArray(rows)||rows.length>limit)throw Error('invalid collection');
 let bytes=0;const copy=[];
 for(const item of rows){
  const json=JSON.stringify(item);
  if(typeof json!=='string')throw Error('invalid item');
  const n=Buffer.byteLength(json);bytes+=n;
  if(n>perItem||bytes>budget)throw Error('collection budget');
  copy.push(JSON.parse(json));
 }
 return copy;
}
function createConstitutionalPrivilegeEvidenceCustodyWriter({databaseId,registryId,readQuery,custodyReadQuery,appendQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,custodyReadQuery,appendQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent source, custody and trust adapters required');
 return Object.freeze({async append(entries,signal){
  let attempted=false,identity={};
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const history=copyBounded(entries,10000,16384,64*1024*1024),p=history.at(-1),d=entryDigest(p);
   if(!d||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==history.length)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const evidence=JSON.stringify(p),scope={databaseId,registryId,signal};
   const anchor=structuredClone(await anchorProvider(scope));
   if(signal?.aborted||anchor?.databaseId!==databaseId||anchor.registryId!==registryId||anchor.revision!==p.revision||anchor.digest!==d)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const r=await readQuery({text:SELECT,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const rows=copyBounded(r.rows,10000,140000,64*1024*1024),json=JSON.stringify(rows);
   if(Buffer.byteLength(json)>67108864)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const s=snapshot(rows,databaseId,registryId);
   if(s.digest!==p.snapshotDigest||counts.some(k=>s[k]!==p[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   const historicalSnapshotProvider=async q=>{
    const prior=history[q.revision-1];
    if(signal?.aborted||!prior||q.revision>=p.revision||q.entryDigest!==entryDigest(prior)||q.snapshotDigest!==prior.snapshotDigest)throw Error('invalid history request');
    const stored=await custodyReadQuery({text:SELECT_STORED,values:[databaseId,registryId,q.revision],signal});
    if(signal?.aborted||!one(stored))throw Error('missing custody snapshot');
    const x=stored.rows[0];
    if(String(x.revision)!==String(q.revision)||x.entry_digest!==q.entryDigest||x.snapshot_digest!==q.snapshotDigest||!Array.isArray(x.snapshot_rows)||x.snapshot_rows.length!==prior.count)throw Error('custody binding mismatch');
    const captured=copyBounded(x.snapshot_rows,10000,140000,64*1024*1024);
    return {rows:captured,rowCount:captured.length};
   };
   const audit=await createIntegratedConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery:async()=>({rows,rowCount:rows.length}),historyProvider:async()=>history,anchorProvider:async()=>anchor,rootProvider,historicalSnapshotProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.revision!==p.revision||audit.headDigest!==d||audit.snapshotDigest!==s.digest||counts.some(k=>audit[k]!==s[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');
   identity={revision:p.revision,entryDigest:d,snapshotDigest:s.digest};
   attempted=true;
   const saved=await appendQuery({text:INSERT,values:[databaseId,registryId,p.revision,p.previousDigest,d,s.digest,s.count,s.pending,s.consumed,s.legacyCount,s.currentCount,evidence,json],signal});
   if(signal?.aborted||!one(saved)||String(saved.rows[0].revision)!==String(p.revision)||saved.rows[0].entry_digest!==d)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_APPEND_UNCONFIRMED',identity);
   return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW',identity);
  }catch(_){return result(attempted?'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_APPEND_UNCONFIRMED':'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED',attempted?identity:{});}
 }});
}
module.exports={INSERT,SELECT_STORED,createConstitutionalPrivilegeEvidenceCustodyWriter};
