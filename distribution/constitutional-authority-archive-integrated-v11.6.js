'use strict';
// v11.6: verify all historical checkpoint references and the exact latest archive snapshot.
// Independent sources and their freshness are deployment obligations.
const {inspectSuccession}=require('./constitutional-authority-archive-succession-v11.5');
const {snapshot}=require('./constitutional-authority-archive-anchor-v11.4');
const {SELECT,createAuthorityArchiveAuditor}=require('./constitutional-authority-archive-continuity-v11.3');
const {SELECT:CHECKPOINT_SELECT}=require('./attestation-checkpoint-reader-v10.3');
const ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createIntegratedAuthorityArchiveAuditor({databaseId,registryId,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveHistoryProvider,archiveAnchorProvider,archiveWitnessRootProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveHistoryProvider,archiveAnchorProvider,archiveWitnessRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent sources required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('INTEGRATED_ARCHIVE_UNTRUSTED');
   const scope={databaseId,registryId,signal};
   const anchor=structuredClone(await archiveAnchorProvider(scope));
   const source=await archiveHistoryProvider(scope);
   if(signal?.aborted||!Array.isArray(source)||!source.length||source.length>10000)return result('INTEGRATED_SUCCESSION_BLOCKED');
   const entries=structuredClone(source);
   const succession=await inspectSuccession({databaseId,registryId,entries,anchor,rootProvider:archiveWitnessRootProvider,signal});
   if(signal?.aborted||succession.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('INTEGRATED_SUCCESSION_BLOCKED');
   const a=await archiveQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(a?.rows)||a.rowCount!==a.rows.length||a.rows.length>10000)return result('INTEGRATED_ARCHIVE_UNTRUSTED');
   const rows=structuredClone(a.rows),s=snapshot(rows);
   if(s.digest!==succession.archiveDigest||s.count!==succession.count||s.consumed!==succession.consumed)return result('INTEGRATED_ARCHIVE_DIVERGENCE');
   const c=await checkpointQuery({text:CHECKPOINT_SELECT,values:[registryId],signal});
   if(signal?.aborted||!Array.isArray(c?.rows)||c.rowCount!==c.rows.length||!c.rows.length||c.rows.length>10000)return result('INTEGRATED_ARCHIVE_UNTRUSTED');
   const chain=structuredClone(c.rows);
   const audit=await createAuthorityArchiveAuditor({databaseId,registryId,archiveQuery:async()=>({rows,rowCount:rows.length}),checkpointQuery:async()=>({rows:chain,rowCount:chain.length}),anchorProvider,witnessRootProvider,authorityRootProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('INTEGRATED_ARCHIVE_BLOCKED',{audit});
   if(audit.currentRevision!==succession.checkpointRevision||audit.currentHeadDigest!==succession.checkpointHead||entries.some(p=>chain[p.checkpointRevision-1]?.entry_digest!==p.checkpointHead))return result('INTEGRATED_HISTORICAL_CHECKPOINT_DIVERGENCE');
   return result('INTEGRATED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{archiveRevision:succession.revision,archiveHeadDigest:succession.headDigest,...s,audit});
  }catch(_){return result('INTEGRATED_ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={createIntegratedAuthorityArchiveAuditor};
