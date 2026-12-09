'use strict';
// v22.7: independent read-only constitutional privilege evidence custody verification. A stored, verified archive
// is not proof of live source freshness or operational authority.
const {snapshot}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-anchor-v22.0');
const {entryDigest,inspectSuccession}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-succession-v22.1');
const {createIntegratedConstitutionalPrivilegeEvidenceAuditor}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-integrated-v22.2');
const SELECT_HISTORY='SELECT database_id,registry_id,revision,previous_digest,entry_digest,snapshot_digest,record_count,pending_count,consumed_count,legacy_count,current_count,evidence FROM palaco_privilege_evidence_custody.checkpoints WHERE database_id=$1 AND registry_id=$2 ORDER BY revision LIMIT 10001';
const SELECT_SNAPSHOT='SELECT revision,entry_digest,snapshot_digest,snapshot_rows FROM palaco_privilege_evidence_custody.checkpoints WHERE database_id=$1 AND registry_id=$2 AND revision=$3::bigint';
const countFields={count:'record_count',pending:'pending_count',consumed:'consumed_count',legacyCount:'legacy_count',currentCount:'current_count'};
const counts=Object.keys(countFields);
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
const one=q=>q?.rowCount===1&&Array.isArray(q.rows)&&q.rows.length===1;
function createConstitutionalPrivilegeEvidenceCustodyReader({databaseId,registryId,readQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent custody read and historical trust adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const anchor=structuredClone(await anchorProvider({databaseId,registryId,signal}));
   if(signal?.aborted||anchor?.databaseId!==databaseId||anchor.registryId!==registryId||!Number.isSafeInteger(anchor.revision)||anchor.revision<1||anchor.revision>10000||typeof anchor.digest!=='string'||!/^[a-f0-9]{64}$/.test(anchor.digest))return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const q=await readQuery({text:SELECT_HISTORY,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(q?.rows)||q.rowCount!==q.rows.length||q.rows.length!==anchor.revision)return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE');
   const entries=[];let total=0;
   for(let i=0;i<q.rows.length;i++){
    const row=q.rows[i],json=JSON.stringify(row);
    if(typeof json!=='string')return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    const size=Buffer.byteLength(json);total+=size;
    if(signal?.aborted||size>18000||total>64*1024*1024)return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    const x=JSON.parse(json),p=x.evidence,d=entryDigest(p);
    if(!d||Buffer.byteLength(JSON.stringify(p))>16384||x.database_id!==databaseId||x.registry_id!==registryId||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==i+1||String(x.revision)!==String(p.revision)||x.previous_digest!==p.previousDigest||x.entry_digest!==d||x.snapshot_digest!==p.snapshotDigest||counts.some(k=>x[countFields[k]]!==p[k]))return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE',{revision:i+1});
    entries.push(p);
   }
   const chain=await inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal});
   if(signal?.aborted||chain.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED');
   let bytes=0;
   const load=async revision=>{
    const p=entries[revision-1];
    if(!p||signal?.aborted)throw Error('invalid snapshot request');
    const r=await readQuery({text:SELECT_SNAPSHOT,values:[databaseId,registryId,revision],signal});
    if(signal?.aborted||!one(r))throw Error('missing snapshot');
    const x=r.rows[0];
    if(String(x.revision)!==String(revision)||x.entry_digest!==entryDigest(p)||x.snapshot_digest!==p.snapshotDigest||!Array.isArray(x.snapshot_rows)||x.snapshot_rows.length!==p.count)throw Error('snapshot binding mismatch');
    let local=2;const rows=[];
    for(const source of x.snapshot_rows){
     const json=JSON.stringify(source);if(typeof json!=='string')throw Error('invalid row');
     const size=Buffer.byteLength(json);local+=size+(rows.length?1:0);bytes+=size;
     if(size>140000||local>67108864||bytes>128*1024*1024)throw Error('snapshot budget');
     rows.push(JSON.parse(json));
    }
    const s=snapshot(rows,databaseId,registryId);
    if(s.digest!==p.snapshotDigest||counts.some(k=>s[k]!==p[k]))throw Error('snapshot digest mismatch');
    return {rows,rowCount:rows.length};
   };
   const audit=await createIntegratedConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery:async()=>load(entries.length),historyProvider:async()=>entries,anchorProvider:async()=>anchor,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider,historicalSnapshotProvider:async request=>{
    const p=entries[request.revision-1];
    if(!p||request.revision>=entries.length||request.snapshotDigest!==p.snapshotDigest||request.entryDigest!==entryDigest(p))throw Error('historical binding mismatch');
    return load(request.revision);
   }}).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.revision!==chain.revision||audit.headDigest!==chain.headDigest||audit.snapshotDigest!==chain.snapshotDigest||counts.some(k=>audit[k]!==chain[k]))return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_VERIFICATION_BLOCKED');
   return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:audit.revision,headDigest:audit.headDigest,snapshotDigest:audit.snapshotDigest,...Object.fromEntries(counts.map(k=>[k,audit[k]]))});
  }catch(_){return result('STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');}
 }});
}
module.exports={SELECT_HISTORY,SELECT_SNAPSHOT,createConstitutionalPrivilegeEvidenceCustodyReader};
