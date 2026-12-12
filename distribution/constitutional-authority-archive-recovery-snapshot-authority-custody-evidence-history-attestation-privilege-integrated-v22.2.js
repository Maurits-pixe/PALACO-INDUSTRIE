'use strict';
// v22.2: integrate independently anchored succession with exact record continuity.
// A pending challenge may acquire evidence once; legacy challenges may not acquire
// evidence after a snapshot has observed the new protocol. No runtime authority.
const {SELECT,snapshot}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-anchor-v22.0');
const {entryDigest,inspectSuccession}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-succession-v22.1');
const {createHistoricalConstitutionalPrivilegeEvidenceAuditor}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-history-v21.9');
const ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported value');
}
const issuedFields=['challenge','database_id','registry_id','revision','head_digest','protocol','issued_at','expires_at','valid_window'];
const evidenceFields=['evidence_challenge','evidence_protocol','report_digest','report','recorded_at','within_window'];
function createIntegratedConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery,historyProvider,anchorProvider,rootProvider,historicalSnapshotProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[readQuery,historyProvider,anchorProvider,rootProvider,historicalSnapshotProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent archive history, snapshot and trust providers required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_CONTINUITY_UNTRUSTED');
   const scope={databaseId,registryId,signal},anchor=structuredClone(await anchorProvider(scope)),source=await historyProvider(scope);
   if(signal?.aborted||!Array.isArray(source)||!source.length||source.length>10000)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_CONTINUITY_UNTRUSTED');
   const entries=[];let historyBytes=0;
   for(const p of source){
    const b=canonical(p),n=Buffer.byteLength(b);historyBytes+=n;
    if(n>16384||historyBytes>64*1024*1024)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_CONTINUITY_UNTRUSTED');
    entries.push(JSON.parse(b));
   }
   const chain=await inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal});
   if(signal?.aborted||chain.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED');
   let prior=new Map(),modernObserved=false,totalBytes=0;
   for(let i=0;i<entries.length;i++){
    const p=entries[i],revision=i+1;
    const q=i===entries.length-1?await readQuery({text:SELECT,values:[databaseId,registryId],signal}):await historicalSnapshotProvider({...scope,revision,snapshotDigest:p.snapshotDigest,entryDigest:entryDigest(p)});
    if(signal?.aborted||!Array.isArray(q?.rows)||q.rowCount!==q.rows.length||q.rows.length>10000)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_DIVERGENCE',{revision});
    const rows=[];
    for(const row of q.rows){
     const b=canonical(row),n=Buffer.byteLength(b);totalBytes+=n;
     if(n>140000||totalBytes>128*1024*1024)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_CONTINUITY_UNTRUSTED',{revision});
     rows.push(JSON.parse(b));
    }
    const s=snapshot(rows,databaseId,registryId);
    if(s.digest!==p.snapshotDigest||['count','pending','consumed','legacyCount','currentCount'].some(k=>s[k]!==p[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_DIVERGENCE',{revision});
    const next=new Map();
    for(const row of rows){
     const issued=canonical(issuedFields.map(k=>k==='revision'?String(row[k]):row[k]));
     const evidence=row.evidence_challenge===null?null:canonical(evidenceFields.map(k=>row[k]));
     const previous=prior.get(row.challenge);
     if(previous&&(previous.issued!==issued||(previous.evidence!==null&&previous.evidence!==evidence)))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE',{revision,challenge:row.challenge});
     if(modernObserved&&row.protocol==='20.8'&&(!previous||(previous.evidence===null&&evidence!==null)))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_PROTOCOL_HISTORY_DIVERGENCE',{revision,challenge:row.challenge});
     next.set(row.challenge,{issued,evidence});
    }
    for(const challenge of prior.keys())if(!next.has(challenge))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE',{revision,challenge});
    const audit=await createHistoricalConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery:async()=>({rows:rows.map(({issued_at,expires_at,recorded_at,...r})=>r),rowCount:rows.length}),historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}).inspect(signal);
    if(signal?.aborted||audit.status!=='HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.checked!==s.count||['pending','consumed','legacyCount','currentCount'].some(k=>audit[k]!==s[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{revision,audit});
    modernObserved=modernObserved||rows.some(r=>r.protocol==='21.5');
    prior=next;
   }
   return result('INTEGRATED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:chain.revision,headDigest:chain.headDigest,snapshotDigest:chain.snapshotDigest,count:chain.count,pending:chain.pending,consumed:chain.consumed,legacyCount:chain.legacyCount,currentCount:chain.currentCount});
  }catch(_){return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_CONTINUITY_UNTRUSTED');}
 }});
}
module.exports={createIntegratedConstitutionalPrivilegeEvidenceAuditor};
