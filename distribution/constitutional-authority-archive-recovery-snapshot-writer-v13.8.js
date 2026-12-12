'use strict';
// v13.8: verified snapshot custody append. The proposed head must be independently
// pinned. The append adapter must resolve only after durable commit.
// A recorded snapshot is evidence of the captured read, not a claim of live freshness.
const {SELECT,snapshot}=require('./constitutional-authority-archive-recovery-anchor-v13.2');
const {entryDigest}=require('./constitutional-authority-archive-recovery-succession-v13.3');
const {createIntegratedRecoveryRegistryAuditor}=require('./constitutional-authority-archive-recovery-integrated-v13.4');
const INSERT='SELECT revision,entry_digest FROM palaco_recovery_snapshot_custody.append_checkpoint($1,$2,$3::bigint,$4,$5,$6,$7::integer,$8::integer,$9::integer,$10::integer,$11::jsonb,$12::jsonb)';
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createSnapshotCustodyWriter({databaseId,registryId,readQuery,appendQuery,anchorProvider,rootProvider,historicalSnapshotProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,appendQuery,anchorProvider,rootProvider,historicalSnapshotProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent custody and trust adapters required');
 return Object.freeze({async append(entries,signal){
  let attempted=false;
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const history=structuredClone(entries),p=history.at(-1),d=entryDigest(p);
   if(!d||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==history.length)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const evidence=JSON.stringify(p);
   if(Buffer.byteLength(evidence)>16384)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const anchor=structuredClone(await anchorProvider({databaseId,registryId,signal}));
   if(signal?.aborted||anchor?.databaseId!==databaseId||anchor.registryId!==registryId||anchor.revision!==p.revision||anchor.digest!==d)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const rows=structuredClone(r.rows),json=JSON.stringify(rows);
   if(Buffer.byteLength(json)>67108864)return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const s=snapshot(rows);
   if(s.digest!==p.snapshotDigest||['count','intents','challenges','consumed'].some(k=>s[k]!==p[k]))return result('SNAPSHOT_VERIFICATION_BLOCKED');
   const audit=await createIntegratedRecoveryRegistryAuditor({databaseId,registryId,readQuery:async()=>({rows,rowCount:rows.length}),historyProvider:async()=>history,anchorProvider:async()=>anchor,rootProvider,historicalSnapshotProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW'||audit.revision!==p.revision||audit.headDigest!==d||audit.snapshotDigest!==s.digest||['count','intents','challenges','consumed'].some(k=>audit[k]!==s[k]))return result('SNAPSHOT_VERIFICATION_BLOCKED');
   attempted=true;
   const saved=await appendQuery({text:INSERT,values:[databaseId,registryId,p.revision,p.previousDigest,d,s.digest,s.count,s.intents,s.challenges,s.consumed,evidence,json],signal});
   if(signal?.aborted||saved?.rowCount!==1||!Array.isArray(saved.rows)||saved.rows.length!==1||String(saved.rows[0].revision)!==String(p.revision)||saved.rows[0].entry_digest!==d)return result('SNAPSHOT_APPEND_UNCONFIRMED');
   return result('SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW',{revision:p.revision,entryDigest:d,snapshotDigest:s.digest});
  }catch(_){return result(attempted?'SNAPSHOT_APPEND_UNCONFIRMED':'SNAPSHOT_VERIFICATION_BLOCKED');}
 }});
}
module.exports={INSERT,createSnapshotCustodyWriter};
