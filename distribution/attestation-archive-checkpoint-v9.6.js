'use strict';
// v9.6: external exact checkpoint pin, independent signature, same-snapshot audit.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {SELECT,createAttestationArchiveAuditor}=require('./attestation-archive-continuity-v9.5');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const fields=['challenge','issued_challenge','issued_database_id','issued_at','expires_at','receipt_challenge','database_id','report_digest','recorded_at','evidence_challenge','report','within_window'];
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported evidence');
}
function snapshot(rows){
 if(!Array.isArray(rows)||rows.length>10000)throw Error('row limit');
 const hash=createHash('sha256').update('PALACO-ATTESTATION-ARCHIVE-V9.6\n');
 let previous='',consumed=0,total=0;
 for(const row of rows){
  if(!row||typeof row.challenge!=='string'||!HEX.test(row.challenge)||row.challenge<=previous)throw Error('row ordering');
  previous=row.challenge;
  if(row.receipt_challenge!==null)consumed++;
  const bytes=canonical(fields.map(k=>row[k]));
  total+=Buffer.byteLength(bytes);
  if(total>64*1024*1024)throw Error('snapshot limit');
  hash.update(createHash('sha256').update(bytes).digest());
 }
 return Object.freeze({count:rows.length,consumed,digest:hash.digest('hex')});
}
function checkpointBytes(p){
 if(!p||typeof p.registryId!=='string'||!ID.test(p.registryId)||typeof p.keyId!=='string'||!ID.test(p.keyId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||!Number.isSafeInteger(p.count)||p.count<0||p.count>10000||
 !Number.isSafeInteger(p.consumed)||p.consumed<0||p.consumed>p.count||typeof p.digest!=='string'||!HEX.test(p.digest))throw Error('invalid checkpoint');
 return Buffer.from(JSON.stringify(['PALACO-ATTESTATION-CHECKPOINT-V9.6',p.registryId,p.revision,p.count,p.consumed,p.digest,p.keyId,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAnchoredAttestationAuditor({registryId,readQuery,rootProvider,checkpointProvider}={}){
 if(typeof registryId!=='string'||!ID.test(registryId)||[readQuery,rootProvider,checkpointProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent adapters required');
 return Object.freeze({async audit(signal){
  try{
   if(signal?.aborted)return result('ANCHOR_UNTRUSTED');
   const {pin,root,expectedRevision,expectedDigest}=structuredClone(await checkpointProvider(registryId,signal));
   if(signal?.aborted||pin.registryId!==registryId||pin.revision!==expectedRevision||pin.digest!==expectedDigest||
    root?.enabled!==true||root.revoked!==false||root.keyId!==pin.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
    typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature))return result('ANCHOR_UNTRUSTED');
   const key=createPublicKey(root.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||!verify(null,checkpointBytes(pin),key,Buffer.from(pin.signature,'base64')))return result('ANCHOR_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('ANCHOR_UNTRUSTED');
   const rows=structuredClone(r.rows),s=snapshot(rows);
   if(s.count!==pin.count||s.consumed!==pin.consumed||s.digest!==pin.digest)return result('ARCHIVE_CHECKPOINT_DIVERGENCE');
   const audit=await createAttestationArchiveAuditor({readQuery:async()=>({rows,rowCount:rows.length}),rootProvider}).audit(signal);
   if(signal?.aborted||audit.status!=='ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('ANCHORED_ARCHIVE_BLOCKED',{audit});
   return result('ANCHORED_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:pin.revision,...s,audit});
  }catch(_){return result('ANCHOR_UNTRUSTED');}
 }});
}
module.exports={snapshot,checkpointBytes,createAnchoredAttestationAuditor};
