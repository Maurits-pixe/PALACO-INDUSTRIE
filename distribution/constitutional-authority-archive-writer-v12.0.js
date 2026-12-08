'use strict';
// v12.0: verified archive persistence. appendQuery must resolve only after durable commit.
// External proposed-head trust and freshness must be independently provisioned.
const {entryDigest}=require('./constitutional-authority-archive-succession-v11.5');
const {createIntegratedAuthorityArchiveAuditor}=require('./constitutional-authority-archive-integrated-v11.6');
const INSERT='SELECT revision,entry_digest FROM palaco_constauth_archive.append_checkpoint($1,$2,$3::bigint,$4,$5,$6,$7::bigint,$8,$9::integer,$10::integer,$11::jsonb)';
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createArchiveWriter({databaseId,registryId,appendQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[appendQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent sources and durable append adapter required');
 return Object.freeze({async append(entries,signal){
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('APPEND_UNCONFIRMED');
   const history=structuredClone(entries),p=history.at(-1),digest=entryDigest(p);
   if(!digest||p.databaseId!==databaseId||p.registryId!==registryId)return result('ARCHIVE_VERIFICATION_BLOCKED');
   const evidence=JSON.stringify(p);
   if(Buffer.byteLength(evidence)>16384)return result('ARCHIVE_VERIFICATION_BLOCKED');
   const audit=await createIntegratedAuthorityArchiveAuditor({databaseId,registryId,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveHistoryProvider:async()=>history,archiveAnchorProvider,archiveWitnessRootProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.archiveRevision!==p.revision||audit.archiveHeadDigest!==digest)return result('ARCHIVE_VERIFICATION_BLOCKED');
   const r=await appendQuery({text:INSERT,values:[databaseId,registryId,p.revision,p.previousDigest,digest,p.archiveDigest,p.checkpointRevision,p.checkpointHead,p.count,p.consumed,evidence],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||String(r.rows[0].revision)!==String(p.revision)||r.rows[0].entry_digest!==digest)return result('APPEND_UNCONFIRMED');
   return result('ARCHIVE_CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW',{revision:p.revision,entryDigest:digest});
  }catch(_){return result('APPEND_UNCONFIRMED');}
 }});
}
module.exports={INSERT,createArchiveWriter};
