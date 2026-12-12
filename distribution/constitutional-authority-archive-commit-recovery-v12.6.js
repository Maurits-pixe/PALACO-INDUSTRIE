'use strict';
// v12.6: read-only recovery of a previously attempted archive append.
// Intent must come from independent durable custody, never the queried archive.
const {entryDigest}=require('./constitutional-authority-archive-succession-v11.5');
const {SELECT,createArchiveReader}=require('./constitutional-authority-archive-reader-v12.1');
const {createHash}=require('node:crypto');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
function intentDigest(p){
 const d=entryDigest(p);
 if(!d)throw new TypeError('Invalid original checkpoint');
 return createHash('sha256').update(JSON.stringify(['PALACO-ARCHIVE-COMMIT-INTENT-V12.6',p.databaseId,p.registryId,p.revision,p.previousDigest,d,p.archiveDigest,p.checkpointRevision,p.checkpointHead,p.count,p.consumed,'DENY','HOLD'])).digest('hex');
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createCommitRecoveryAuditor({databaseId,registryId,readQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider,intentProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[readQuery,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider,intentProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent intent custody and read adapters required');
 return Object.freeze({async inspect(expectedIntentDigest,signal){
  try{
   if(signal?.aborted||typeof expectedIntentDigest!=='string'||!HEX.test(expectedIntentDigest))return result('COMMIT_RECOVERY_UNTRUSTED');
   const p=structuredClone(await intentProvider({databaseId,registryId,intentDigest:expectedIntentDigest,signal}));
   if(signal?.aborted||p?.databaseId!==databaseId||p.registryId!==registryId||Buffer.byteLength(JSON.stringify(p))>16384||intentDigest(p)!==expectedIntentDigest)return result('COMMIT_RECOVERY_UNTRUSTED');
   const digest=entryDigest(p);
   const r=await readQuery({text:SELECT,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||!r.rows.length||r.rows.length>10000)return result('COMMIT_RECOVERY_UNCONFIRMED');
   const rows=structuredClone(r.rows);
   const audit=await createArchiveReader({databaseId,registryId,readQuery:async()=>({rows,rowCount:rows.length}),archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='STORED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('COMMIT_RECOVERY_UNCONFIRMED');
   if(p.revision>audit.revision)return result('COMMIT_NOT_OBSERVED_PENDING_HUMAN_REVIEW',{intentDigest:expectedIntentDigest,revision:p.revision,observedRevision:audit.revision,observedHeadDigest:audit.headDigest});
   const stored=rows[p.revision-1];
   if(stored?.entry_digest!==digest||intentDigest(stored.evidence)!==expectedIntentDigest)return result('COMMIT_HISTORY_CONFLICT',{intentDigest:expectedIntentDigest,revision:p.revision,observedRevision:audit.revision,observedHeadDigest:audit.headDigest});
   return result('COMMIT_OBSERVED_PENDING_HUMAN_REVIEW',{intentDigest:expectedIntentDigest,revision:p.revision,entryDigest:digest,observedRevision:audit.revision,observedHeadDigest:audit.headDigest});
  }catch(_){return result('COMMIT_RECOVERY_UNTRUSTED');}
 }});
}
module.exports={intentDigest,createCommitRecoveryAuditor};
