'use strict';
// v8.1 trusted append adapter: verifies entire proposed history against an independently supplied anchor.
const {entryDigest,inspectSuccession}=require('./forensic-checkpoint-succession-v8.0');
const INSERT='INSERT INTO palaco_forensic_succession.checkpoints(registry_id,revision,previous_digest,entry_digest,archive_digest,record_count,consumed_count,evidence) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING revision,entry_digest';
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createSuccessionWriter({registryId,appendQuery,anchorProvider,rootProvider}={}){
 if(typeof registryId!=='string'||typeof appendQuery!=='function'||typeof anchorProvider!=='function'||typeof rootProvider!=='function')throw new TypeError('Independent anchor and trusted writer required');
 return Object.freeze({async append(entries,signal){
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('APPEND_UNCONFIRMED');
   const history=JSON.parse(JSON.stringify(entries)),p=history.at(-1),digest=entryDigest(p);
   if(!digest)return result('APPEND_UNCONFIRMED');
   const anchor=await anchorProvider(registryId,signal);
   const audit=await inspectSuccession({registryId,entries:history,anchor,rootProvider,signal});
   if(signal?.aborted||audit.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW')return result('APPEND_UNCONFIRMED');
   const evidence=JSON.stringify(p);
   if(Buffer.byteLength(evidence)>16384)return result('APPEND_UNCONFIRMED');
   const r=await appendQuery({text:INSERT,values:[registryId,p.revision,p.previousDigest,digest,p.archiveDigest,p.count,p.consumed,evidence],signal});
   if(signal?.aborted||r?.rowCount!==1||r.rows?.length!==1||String(r.rows[0].revision)!==String(p.revision)||r.rows[0].entry_digest!==digest)return result('APPEND_UNCONFIRMED');
   return result('CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW');
  }catch(_){return result('APPEND_UNCONFIRMED');}
 }});
}
module.exports={INSERT,createSuccessionWriter};
