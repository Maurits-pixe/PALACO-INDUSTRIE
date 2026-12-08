'use strict';
// v13.9: independent stored snapshot readback. A verified custody head is not
// evidence of live source freshness. External head and roots remain mandatory.
// Fetch metadata separately from snapshots to avoid unbounded bulk payloads.
const {snapshot}=require('./constitutional-authority-archive-recovery-anchor-v13.2');
const {entryDigest,inspectSuccession}=require('./constitutional-authority-archive-recovery-succession-v13.3');
const {createIntegratedRecoveryRegistryAuditor}=require('./constitutional-authority-archive-recovery-integrated-v13.4');
const SELECT_HISTORY='SELECT database_id,registry_id,revision,previous_digest,entry_digest,snapshot_digest,record_count,intent_count,challenge_count,consumed_count,evidence FROM palaco_recovery_snapshot_custody.checkpoints WHERE database_id=$1 AND registry_id=$2 ORDER BY revision LIMIT 10001';
const SELECT_SNAPSHOT='SELECT revision,entry_digest,snapshot_digest,snapshot_rows FROM palaco_recovery_snapshot_custody.checkpoints WHERE database_id=$1 AND registry_id=$2 AND revision=$3::bigint';
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
const one=r=>r?.rowCount===1&&Array.isArray(r.rows)&&r.rows.length===1;
function createSnapshotCustodyReader({databaseId,registryId,readQuery,anchorProvider,rootProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,anchorProvider,rootProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent custody read and trust adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('STORED_SNAPSHOT_UNTRUSTED');
   const anchor=structuredClone(await anchorProvider({databaseId,registryId,signal}));
   if(signal?.aborted||anchor?.databaseId!==databaseId||anchor.registryId!==registryId||!Number.isSafeInteger(anchor.revision)||anchor.revision<1||anchor.revision>10000||typeof anchor.digest!=='string'||!/^[a-f0-9]{64}$/.test(anchor.digest))return result('STORED_SNAPSHOT_UNTRUSTED');
   const r=await readQuery({text:SELECT_HISTORY,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length!==anchor.revision)return result('STORED_SNAPSHOT_DIVERGENCE');
   const entries=[];let total=0;
   for(let i=0;i<r.rows.length;i++){
    const row=structuredClone(r.rows[i]),p=row.evidence;
    const size=Buffer.byteLength(JSON.stringify(p));
    total+=size;
    if(signal?.aborted||size>16384||total>64*1024*1024)return result('STORED_SNAPSHOT_UNTRUSTED');
    if(!p||row.database_id!==databaseId||row.registry_id!==registryId||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==i+1||String(row.revision)!==String(p.revision)||row.previous_digest!==p.previousDigest||row.snapshot_digest!==p.snapshotDigest||row.record_count!==p.count||row.intent_count!==p.intents||row.challenge_count!==p.challenges||row.consumed_count!==p.consumed||!entryDigest(p)||row.entry_digest!==entryDigest(p))return result('STORED_SNAPSHOT_DIVERGENCE',{revision:i+1});
    entries.push(p);
   }
   const chain=await inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal});
   if(signal?.aborted||chain.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('STORED_SNAPSHOT_SUCCESSION_BLOCKED');
   let bytes=0;
   const load=async revision=>{
    const p=entries[revision-1];
    if(!p||signal?.aborted)throw Error('invalid snapshot request');
    const q=await readQuery({text:SELECT_SNAPSHOT,values:[databaseId,registryId,revision],signal});
    if(signal?.aborted||!one(q))throw Error('missing snapshot');
    const row=structuredClone(q.rows[0]);
    if(String(row.revision)!==String(revision)||row.entry_digest!==entryDigest(p)||row.snapshot_digest!==p.snapshotDigest||!Array.isArray(row.snapshot_rows)||row.snapshot_rows.length!==p.count)throw Error('snapshot binding mismatch');
    const rows=row.snapshot_rows,size=Buffer.byteLength(JSON.stringify(rows));
    bytes+=size;
    if(size>67108864||bytes>128*1024*1024)throw Error('snapshot budget');
    const s=snapshot(rows);
    if(s.digest!==p.snapshotDigest||['count','intents','challenges','consumed'].some(k=>s[k]!==p[k]))throw Error('snapshot digest mismatch');
    return {rows,rowCount:rows.length};
   };
   const audit=await createIntegratedRecoveryRegistryAuditor({
    databaseId,registryId,
    readQuery:async()=>load(entries.length),
    historyProvider:async()=>entries,
    anchorProvider:async()=>anchor,
    rootProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider,
    historicalSnapshotProvider:async q=>{if(q.snapshotDigest!==entries[q.revision-1]?.snapshotDigest)throw Error('historical digest mismatch');return load(q.revision);}
   }).inspect(signal);
   if(signal?.aborted||audit.status!=='INTEGRATED_RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW'||audit.revision!==chain.revision||audit.headDigest!==chain.headDigest||audit.snapshotDigest!==chain.snapshotDigest)return result('STORED_SNAPSHOT_VERIFICATION_BLOCKED',{audit});
   return result('STORED_RECOVERY_SNAPSHOT_INSPECTED_PENDING_HUMAN_REVIEW',{revision:audit.revision,headDigest:audit.headDigest,snapshotDigest:audit.snapshotDigest,count:audit.count,intents:audit.intents,challenges:audit.challenges,consumed:audit.consumed});
  }catch(_){return result('STORED_SNAPSHOT_UNTRUSTED');}
 }});
}
module.exports={SELECT_HISTORY,SELECT_SNAPSHOT,createSnapshotCustodyReader};
