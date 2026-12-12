'use strict';
// v8.2: verify stored columns and original signatures against independent head.
const {entryDigest,inspectSuccession}=require('./forensic-checkpoint-succession-v8.0');
const SELECT='SELECT registry_id,revision,previous_digest,entry_digest,archive_digest,record_count,consumed_count,evidence FROM palaco_forensic_succession.checkpoints WHERE registry_id=$1 ORDER BY revision LIMIT 10001';
const blocked=()=>Object.freeze({status:'STORED_SUCCESSION_UNTRUSTED',authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createSuccessionReader({registryId,readQuery,anchorProvider,rootProvider}={}){
 if(typeof registryId!=='string'||typeof readQuery!=='function'||typeof anchorProvider!=='function'||typeof rootProvider!=='function')throw new TypeError('Independent sources required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return blocked();
   const anchor=JSON.parse(JSON.stringify(await anchorProvider(registryId,signal)));
   const r=await readQuery({text:SELECT,values:[registryId],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||!r.rows.length||r.rows.length>10000)return blocked();
   const entries=[];
   for(const row of r.rows){
    const p=JSON.parse(JSON.stringify(row.evidence));
    if(Buffer.byteLength(JSON.stringify(p))>16384||row.registry_id!==registryId||p.registryId!==registryId||
     String(row.revision)!==String(p.revision)||row.previous_digest!==p.previousDigest||
     row.archive_digest!==p.archiveDigest||row.record_count!==p.count||row.consumed_count!==p.consumed||
     !entryDigest(p)||row.entry_digest!==entryDigest(p))return blocked();
    entries.push(p);
   }
   const audit=await inspectSuccession({registryId,entries,anchor,rootProvider,signal});
   return signal?.aborted||audit.status!=='SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW'?blocked():Object.freeze({...audit,status:'STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW'});
  }catch(_){return blocked();}
 }});
}
module.exports={SELECT,createSuccessionReader};
