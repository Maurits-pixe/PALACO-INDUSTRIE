'use strict';
// v10.2 trusted append adapter; appendQuery must resolve only after durable commit: verifies entire proposed history against an independently supplied anchor.
const {entryDigest,inspectSuccession}=require('./attestation-checkpoint-succession-v9.7');
const INSERT='SELECT revision,entry_digest FROM palaco_attestation_succession.append_checkpoint($1,$2::bigint,$3,$4,$5,$6::integer,$7::integer,$8::jsonb)';
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createSuccessionWriter({registryId,appendQuery,anchorProvider,rootProvider}={}){
 if(typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||typeof appendQuery!=='function'||typeof anchorProvider!=='function'||typeof rootProvider!=='function')throw new TypeError('Independent anchor and trusted writer required');
 return Object.freeze({async append(entries,signal){
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('APPEND_UNCONFIRMED');
   const history=structuredClone(entries),p=history.at(-1),digest=entryDigest(p);
   const evidence=JSON.stringify(p);
   if(typeof evidence!=='string'||Buffer.byteLength(evidence)>16384)return result('APPEND_UNCONFIRMED');
   if(!digest)return result('APPEND_UNCONFIRMED');
   const anchor=structuredClone(await anchorProvider(registryId,signal));
   const audit=await inspectSuccession({registryId,entries:history,anchor,rootProvider,signal});
   if(signal?.aborted||audit.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('APPEND_UNCONFIRMED');
   const r=await appendQuery({text:INSERT,values:[registryId,p.revision,p.previousDigest,digest,p.archiveDigest,p.count,p.consumed,evidence],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||String(r.rows[0].revision)!==String(p.revision)||r.rows[0].entry_digest!==digest)return result('APPEND_UNCONFIRMED');
   return result('CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW');
  }catch(_){return result('APPEND_UNCONFIRMED');}
 }});
}
module.exports={INSERT,createSuccessionWriter};
