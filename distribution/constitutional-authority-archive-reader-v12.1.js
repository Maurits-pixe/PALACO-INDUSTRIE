'use strict';
// v12.1: independent persisted history readback and integrated evidence verification.
// No write, repair, retry or authorization capability.
const {entryDigest}=require('./constitutional-authority-archive-succession-v11.5');
const {createIntegratedAuthorityArchiveAuditor}=require('./constitutional-authority-archive-integrated-v11.6');
const SELECT='SELECT database_id,registry_id,revision,previous_digest,entry_digest,archive_digest,checkpoint_revision,checkpoint_head,record_count,consumed_count,evidence FROM palaco_constauth_archive.checkpoints WHERE database_id=$1 AND registry_id=$2 ORDER BY revision LIMIT 10001';
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createArchiveReader({databaseId,registryId,readQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent sources and readback adapter required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('STORED_ARCHIVE_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||!r.rows.length||r.rows.length>10000)return result('STORED_ARCHIVE_UNTRUSTED');
   const entries=[];let total=0;
   for(const row of r.rows){
    const p=structuredClone(row.evidence),json=JSON.stringify(p);
    if(typeof json!=='string'||Buffer.byteLength(json)>16384)return result('STORED_ARCHIVE_UNTRUSTED');
    total+=Buffer.byteLength(json);
    if(total>64*1024*1024)return result('STORED_ARCHIVE_UNTRUSTED');
    const digest=entryDigest(p);
    if(!digest||row.database_id!==databaseId||row.registry_id!==registryId||p.databaseId!==databaseId||p.registryId!==registryId||
     p.revision!==entries.length+1||String(row.revision)!==String(p.revision)||row.previous_digest!==p.previousDigest||
     row.entry_digest!==digest||row.archive_digest!==p.archiveDigest||String(row.checkpoint_revision)!==String(p.checkpointRevision)||
     row.checkpoint_head!==p.checkpointHead||row.record_count!==p.count||row.consumed_count!==p.consumed)return result('STORED_ARCHIVE_DIVERGENCE');
    entries.push(p);
   }
   const audit=await createIntegratedAuthorityArchiveAuditor({databaseId,registryId,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveHistoryProvider:async()=>entries,archiveAnchorProvider,archiveWitnessRootProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('STORED_ARCHIVE_VERIFICATION_BLOCKED',{audit});
   return result('STORED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:audit.archiveRevision,headDigest:audit.archiveHeadDigest,count:audit.count,consumed:audit.consumed,digest:audit.digest});
  }catch(_){return result('STORED_ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={SELECT,createArchiveReader};
