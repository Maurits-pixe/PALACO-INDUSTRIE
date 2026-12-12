'use strict';
// v6.2 read-only integrity inspector; operates against separately pinned
// checkpoint, NOT against only the same database being inspected.
const {createHash}=require('node:crypto');
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const HEX=/^[a-f0-9]{64}$/;
const ZERO='0'.repeat(64),MAX=10000;
const SELECT=[
 'SELECT namespace,event_sequence,previous_digest,event_digest,',
 'principal_id,request_id,request_digest,timestamp_ms,readiness,',
 'finding,authorization_status,go13_status',
 'FROM palaco_proof_audit_chain.events',
 'WHERE namespace=$1 ORDER BY event_sequence ASC LIMIT 10001'
].join('\n');
const APPEND=[
 'SELECT event_sequence,event_digest FROM palaco_proof_audit_chain.append_event(',
 '$1,$2,$3,$4,$5::bigint,$6,$7)'
].join('\n');
const validInteger=(v,min)=>/^(0|[1-9][0-9]*)$/.test(String(v))&&
 Number.isSafeInteger(Number(v))&&Number(v)>=min?Number(v):null;
function auditDigest(row,previous){
 const sequence=validInteger(row?.event_sequence,1);
 const time=validInteger(row?.timestamp_ms,0);
 if(sequence===null||time===null||!HEX.test(previous||'')||
  !NS.test(row?.namespace||'')||
  !/^[A-Za-z0-9][A-Za-z0-9._-]{2,79}$/.test(row?.principal_id||'')||
  row.authorization_status!=='DENY'||row.go13_status!=='HOLD'||
  (row.request_id!==null&&
   !/^[A-Za-z0-9][A-Za-z0-9._-]{7,63}$/.test(row.request_id||''))||
  (row.request_digest!==null&&!HEX.test(row.request_digest||''))||
  !/^[A-Z_]{3,100}$/.test(row.readiness||'')||
  (row.finding!==null&&!/^[A-Z_]{3,100}$/.test(row.finding||'')))
  return null;
 const canonical=[
  'PALACO-PROOF-AUDIT-CHAIN-V6.2',row.namespace,String(sequence),
  previous,row.principal_id,row.request_id??'-',row.request_digest??'-',
  String(time),row.readiness,row.finding??'-','DENY','HOLD',''
 ].join('\n');
 return createHash('sha256').update(canonical).digest('hex');
}
function blocked(code){return Object.freeze({
 readiness:'BLOCKED',authorization:'DENY',go13:'HOLD',
 mayAdvance:false,mayRestore:false,mayReconcile:false,
 maySynchronize:false,mayInstall:false,mayPublish:false,
 findings:Object.freeze([code])
});}
function createChainedAuditWriter({namespace,query}={}){
 if(!NS.test(namespace||'')||typeof query!=='function')
  throw new TypeError('Restricted audit writer required');
 return Object.freeze({namespace,
  async append(event,signal){
   if(signal?.aborted||event?.namespace!==namespace||
    event?.schemaVersion!=='palaco.distribution.proof-verification-audit.v1'||
    event.authorization!=='DENY'||event.go13!=='HOLD')return false;
   let r;
   try{r=await query({text:APPEND,values:[
    namespace,event.principalId,event.requestId,event.requestDigest,
    event.timestampMs,event.readiness,event.finding
   ],signal});}catch(_){return false;}
   return !signal?.aborted&&r?.rowCount===1&&
    r.rows?.length===1&&validInteger(r.rows[0].event_sequence,1)!==null&&
    HEX.test(r.rows[0].event_digest||'');
  }
 });
}
function createChainedAuditVerifier({namespace,query,pinnedHeadProvider}={}){
 if(!NS.test(namespace||'')||typeof query!=='function'||
  typeof pinnedHeadProvider!=='function')
  throw new TypeError('Independent pinned audit head required');
 return Object.freeze({namespace,async inspect(signal){
  if(signal?.aborted)return blocked('AUDIT_CHAIN_ABORTED');
  let result,pin;
  try{
   [result,pin]=await Promise.all([
    query({text:SELECT,values:[namespace],signal}),
    pinnedHeadProvider(namespace,signal)
   ]);
  }catch(_){return blocked('AUDIT_CHAIN_SOURCE_UNAVAILABLE');}
  if(signal?.aborted)return blocked('AUDIT_CHAIN_ABORTED');
  if(!result||!Array.isArray(result.rows)||
   result.rowCount!==result.rows.length||
   result.rows.length===0||result.rows.length>MAX)
   return blocked('AUDIT_CHAIN_MISSING_OR_OVERSIZED');
  const pinnedSequence=validInteger(pin?.sequence,1);
  if(pinnedSequence===null||!HEX.test(pin?.digest||''))
   return blocked('AUDIT_CHAIN_PIN_UNAVAILABLE');
  let prev=ZERO,sequence=0,atPin=null;
  for(const row of result.rows){
   if(signal?.aborted)return blocked('AUDIT_CHAIN_ABORTED');
   const n=validInteger(row?.event_sequence,1);
   if(row.namespace!==namespace||n!==sequence+1||
    row.previous_digest!==prev)return blocked('AUDIT_CHAIN_ORDER_OR_LINK_INVALID');
   const computed=auditDigest(row,prev);
   if(!computed||computed!==row.event_digest)
    return blocked('AUDIT_CHAIN_CONTENT_INVALID');
   sequence=n;prev=computed;
   if(sequence===pinnedSequence)atPin=prev;
  }
  if(!atPin||atPin!==pin.digest)
   return blocked('AUDIT_CHAIN_ROLLBACK_OR_FORK');
  return Object.freeze({
   readiness:'PROOF_AUDIT_CHAIN_VERIFIED_NON_AUTHORIZING',
   authorization:'DENY',go13:'HOLD',
   sequence,digest:prev,
   mayAdvance:false,mayRestore:false,mayReconcile:false,
   maySynchronize:false,mayInstall:false,mayPublish:false,
   findings:Object.freeze([])
  });
 }});
}
module.exports={ZERO,SELECT,APPEND,auditDigest,createChainedAuditWriter,
 createChainedAuditVerifier};
