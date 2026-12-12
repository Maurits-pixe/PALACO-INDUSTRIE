'use strict';
// v13.4: verify historical snapshots against dual-witness succession, and preserve
// immutable intent, challenge and receipt records across every transition.
// Historical snapshot custody and independent head freshness remain external duties.
const {createHash}=require('node:crypto');
const {snapshot,SELECT}=require('./constitutional-authority-archive-recovery-anchor-v13.2');
const {inspectSuccession}=require('./constitutional-authority-archive-recovery-succession-v13.3');
const {createRecoveryRegistryAuditor}=require('./constitutional-authority-archive-recovery-readback-v13.1');
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported evidence');
}
const digest=v=>createHash('sha256').update(canonical(v)).digest('hex');
const fields={
 intents:['attempt_id','intent_digest','database_id','registry_id','revision','envelope','intent_recorded_at'],
 challenges:['challenge_intent','observed_revision','observed_head_digest','challenge_issued_at','challenge_expires_at','valid_window'],
 receipts:['receipt_intent','receipt_digest','receipts','receipt_recorded_at','within_window']
};
function records(rows){
 const maps={intents:new Map(),challenges:new Map(),receipts:new Map()};
 function add(kind,key,row){
  const value=digest(fields[kind].map(k=>['revision','observed_revision'].includes(k)?String(row[k]):row[k]));
  const map=maps[kind];
  if(map.has(key)&&map.get(key)!==value)throw Error('inconsistent repeated record');
  map.set(key,value);
 }
 for(const r of rows){
  if(r.intent_key!==r.signed_intent_digest||r.intent_key===null)throw Error('missing intent');
  add('intents',r.intent_key,r);
  if(r.challenge!==null){
   if(r.challenge_key!==r.challenge||r.challenge_intent!==r.intent_key)throw Error('missing challenge');
   add('challenges',r.challenge,r);
  }
  if(r.receipt_key!==null){
   if(r.receipt_key!==r.challenge_key||r.receipt_intent!==r.intent_key)throw Error('missing receipt link');
   add('receipts',r.receipt_key,r);
  }
 }
 return maps;
}
function preserves(previous,next){
 return Object.keys(fields).every(kind=>[...previous[kind]].every(([key,value])=>next[kind].get(key)===value));
}
function createIntegratedRecoveryRegistryAuditor({databaseId,registryId,readQuery,historyProvider,anchorProvider,rootProvider,historicalSnapshotProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,historyProvider,anchorProvider,rootProvider,historicalSnapshotProvider,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent history, snapshot and trust providers required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('RECOVERY_CONTINUITY_UNTRUSTED');
   const scope={databaseId,registryId,signal},anchor=structuredClone(await anchorProvider(scope)),source=await historyProvider(scope);
   if(signal?.aborted||!Array.isArray(source)||!source.length||source.length>10000)return result('RECOVERY_SUCCESSION_BLOCKED');
   const entries=structuredClone(source);
   const succession=await inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal});
   if(signal?.aborted||succession.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('RECOVERY_SUCCESSION_BLOCKED');
   let prior={intents:new Map(),challenges:new Map(),receipts:new Map()},total=0;
   for(const p of entries){
    const r=p.revision===entries.length?await readQuery({text:SELECT,values:[],signal}):await historicalSnapshotProvider({...scope,revision:p.revision,snapshotDigest:p.snapshotDigest});
    if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('RECOVERY_CONTINUITY_UNTRUSTED');
    const rows=structuredClone(r.rows);
    for(const row of rows){total+=Buffer.byteLength(JSON.stringify(row));if(total>128*1024*1024)return result('RECOVERY_CONTINUITY_UNTRUSTED');}
    const s=snapshot(rows);
    if(s.digest!==p.snapshotDigest||['count','intents','challenges','consumed'].some(k=>s[k]!==p[k]))return result('RECOVERY_SNAPSHOT_DIVERGENCE',{revision:p.revision});
    const next=records(rows);
    if(!preserves(prior,next))return result('RECOVERY_HISTORICAL_RECORD_DIVERGENCE',{revision:p.revision});
    const audit=await createRecoveryRegistryAuditor({databaseId,registryId,readQuery:async()=>({rows,rowCount:rows.length}),custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}).inspect(signal);
    if(signal?.aborted||audit.status!=='RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW'||audit.checked!==s.count||audit.intents!==s.intents||audit.challenges!==s.challenges||audit.consumed!==s.consumed)return result('RECOVERY_FORENSIC_VERIFICATION_BLOCKED',{revision:p.revision,audit});
    prior=next;
   }
   return result('INTEGRATED_RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW',{revision:succession.revision,headDigest:succession.headDigest,snapshotDigest:succession.snapshotDigest,count:succession.count,intents:succession.intents,challenges:succession.challenges,consumed:succession.consumed});
  }catch(_){return result('RECOVERY_CONTINUITY_UNTRUSTED');}
 }});
}
module.exports={createIntegratedRecoveryRegistryAuditor};
