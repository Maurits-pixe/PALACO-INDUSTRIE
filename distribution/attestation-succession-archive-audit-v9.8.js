'use strict';
// v9.8: bind independently anchored dual-witness succession to one archive snapshot.
const {inspectSuccession}=require('./attestation-checkpoint-succession-v9.7');
const {snapshot}=require('./attestation-archive-checkpoint-v9.6');
const {SELECT,createAttestationArchiveAuditor}=require('./attestation-archive-continuity-v9.5');
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createSuccessionArchiveAuditor({registryId,readQuery,historyProvider,anchorProvider,witnessRootProvider,evidenceRootProvider}={}){
 if(typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,historyProvider,anchorProvider,witnessRootProvider,evidenceRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Separate trusted adapters required');
 return Object.freeze({async audit(signal){
  try{
   if(signal?.aborted)return result('INTEGRATED_ARCHIVE_UNTRUSTED');
   const anchor=structuredClone(await anchorProvider(registryId,signal));
   const entries=structuredClone(await historyProvider(registryId,signal));
   const chain=await inspectSuccession({registryId,entries,anchor,rootProvider:witnessRootProvider,signal});
   if(signal?.aborted||chain.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('INTEGRATED_SUCCESSION_BLOCKED',{chain});
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('INTEGRATED_ARCHIVE_UNTRUSTED');
   const rows=structuredClone(r.rows),s=snapshot(rows);
   if(s.digest!==chain.archiveDigest||s.count!==chain.count||s.consumed!==chain.consumed)return result('INTEGRATED_ARCHIVE_DIVERGENCE');
   const audit=await createAttestationArchiveAuditor({readQuery:async()=>({rows,rowCount:rows.length}),rootProvider:evidenceRootProvider}).audit(signal);
   if(signal?.aborted||audit.status!=='ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('INTEGRATED_ARCHIVE_BLOCKED',{audit});
   return result('INTEGRATED_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:chain.revision,headDigest:chain.headDigest,...s,audit});
  }catch(_){return result('INTEGRATED_ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={createSuccessionArchiveAuditor};
