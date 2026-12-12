'use strict';
// v11.4: exact externally anchored archive snapshot, no authorization.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {SELECT,createAuthorityArchiveAuditor}=require('./constitutional-authority-archive-continuity-v11.3');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const fields=['challenge','issued_challenge','database_id','registry_id','revision','head_digest','issued_at','expires_at','evidence_challenge','report_digest','report','recorded_at','valid_window','within_window'];
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported archive value');
}
function snapshot(rows){
 if(!Array.isArray(rows)||rows.length>10000)throw Error('row limit');
 const hash=createHash('sha256').update('PALACO-CONSTITUTIONAL-AUTHORITY-ARCHIVE-V11.4\n');
 let previous='',consumed=0,total=0;
 for(const row of rows){
  if(!row||typeof row.challenge!=='string'||!HEX.test(row.challenge)||row.challenge<=previous)throw Error('row order');
  previous=row.challenge;
  if(row.evidence_challenge!==null)consumed++;
  const values=fields.map(k=>k==='revision'&&Number.isSafeInteger(row[k])?String(row[k]):row[k]);
  const bytes=canonical(values);
  total+=Buffer.byteLength(bytes);
  if(total>64*1024*1024)throw Error('snapshot limit');
  hash.update(createHash('sha256').update(bytes).digest());
 }
 return Object.freeze({count:rows.length,consumed,digest:hash.digest('hex')});
}
function checkpointBytes(p){
 if(!p||typeof p.databaseId!=='string'||!ID.test(p.databaseId)||typeof p.registryId!=='string'||!REG.test(p.registryId)||typeof p.keyId!=='string'||!ID.test(p.keyId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||!Number.isSafeInteger(p.checkpointRevision)||p.checkpointRevision<1||p.checkpointRevision>10000||
 typeof p.checkpointHead!=='string'||!HEX.test(p.checkpointHead)||!Number.isSafeInteger(p.count)||p.count<0||p.count>10000||
 !Number.isSafeInteger(p.consumed)||p.consumed<0||p.consumed>p.count||typeof p.digest!=='string'||!HEX.test(p.digest))throw Error('invalid archive anchor');
 return Buffer.from(JSON.stringify(['PALACO-CONSTITUTIONAL-AUTHORITY-ARCHIVE-CHECKPOINT-V11.4',p.databaseId,p.registryId,p.revision,p.checkpointRevision,p.checkpointHead,p.count,p.consumed,p.digest,p.keyId,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function createAnchoredAuthorityArchiveAuditor({databaseId,registryId,archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archivePinProvider,archiveTrustProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[archiveQuery,checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider,archivePinProvider,archiveTrustProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent archive pin and trust adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('ARCHIVE_ANCHOR_UNTRUSTED');
   const pin=structuredClone(await archivePinProvider({databaseId,registryId,signal}));
   const trust=structuredClone(await archiveTrustProvider({databaseId,registryId,signal}));
   const root=trust?.root;
   if(signal?.aborted||pin.databaseId!==databaseId||pin.registryId!==registryId||pin.revision!==trust.expectedRevision||pin.digest!==trust.expectedDigest||pin.checkpointRevision!==trust.expectedCheckpointRevision||pin.checkpointHead!==trust.expectedCheckpointHead||
    root?.enabled!==true||root.revoked!==false||root.keyId!==pin.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature))return result('ARCHIVE_ANCHOR_UNTRUSTED');
   const key=createPublicKey(root.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||!verify(null,checkpointBytes(pin),key,Buffer.from(pin.signature,'base64')))return result('ARCHIVE_ANCHOR_UNTRUSTED');
   const r=await archiveQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('ARCHIVE_ANCHOR_UNTRUSTED');
   const rows=structuredClone(r.rows),s=snapshot(rows);
   if(s.count!==pin.count||s.consumed!==pin.consumed||s.digest!==pin.digest)return result('ARCHIVE_ANCHOR_DIVERGENCE');
   const audit=await createAuthorityArchiveAuditor({databaseId,registryId,archiveQuery:async()=>({rows,rowCount:rows.length}),checkpointQuery,anchorProvider,witnessRootProvider,authorityRootProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.currentRevision!==pin.checkpointRevision||audit.currentHeadDigest!==pin.checkpointHead)return result('ANCHORED_AUTHORITY_ARCHIVE_BLOCKED',{audit});
   return result('ANCHORED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:pin.revision,...s,audit});
  }catch(_){return result('ARCHIVE_ANCHOR_UNTRUSTED');}
 }});
}
module.exports={snapshot,checkpointBytes,createAnchoredAuthorityArchiveAuditor};
