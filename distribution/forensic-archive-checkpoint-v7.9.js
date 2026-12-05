'use strict';
// v7.9: exact archive snapshot pin, independently supplied revision floor and key.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {SELECT,createForensicArchiveAuditor}=require('./forensic-archive-integrity-v7.8');
const HEX=/^[a-f0-9]{64}$/;
const hex=x=>typeof x==='string'&&HEX.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const MAX=10000,MAX_BYTES=64*1024*1024;
function canonical(x,depth=0){
 if(depth>32)throw Error('depth');
 if(x===null||typeof x==='string'||typeof x==='boolean'||Number.isSafeInteger(x))return JSON.stringify(x);
 if(Array.isArray(x))return '['+x.map(v=>canonical(v,depth+1)).join(',')+']';
 if(x&&Object.getPrototypeOf(x)===Object.prototype)return '{'+Object.keys(x).sort().map(k=>JSON.stringify(k)+':'+canonical(x[k],depth+1)).join(',')+'}';
 throw Error('unsupported evidence value');
}
function archiveSnapshot(rows){
 if(!Array.isArray(rows)||rows.length>MAX)throw Error('archive bounds');
 const h=createHash('sha256');h.update('PALACO-FORENSIC-ARCHIVE-V7.9\n');
 let previous='',bytes=0,consumed=0;
 for(const r of rows){
  if(!r||!hex(r.challenge)||r.challenge<=previous)throw Error('archive ordering');
  previous=r.challenge;
  const entry=[r.challenge,r.issued_binding,r.consumed_binding,r.proof_challenge,r.proof_binding,r.checkpoint_digest,r.checkpoint_revision===null?null:String(r.checkpoint_revision),r.proof_digest,r.dossier_challenge,r.dossier];
  const encoded=canonical(entry);
  bytes+=Buffer.byteLength(encoded);if(bytes>MAX_BYTES)throw Error('archive size');
  h.update(hash(encoded)+'\n');if(r.consumed_binding!==null)consumed++;
 }
 return Object.freeze({count:rows.length,consumed,digest:h.digest('hex')});
}
function checkpointBytes(p){
 if(!p||typeof p.registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(p.registryId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||!Number.isSafeInteger(p.count)||p.count<0||p.count>MAX||
 !Number.isSafeInteger(p.consumed)||p.consumed<0||p.consumed>p.count||!hex(p.digest)||
 typeof p.keyId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(p.keyId))return null;
 return Buffer.from(JSON.stringify(['PALACO-FORENSIC-ARCHIVE-CHECKPOINT-V7.9',p.registryId,p.revision,p.count,p.consumed,p.digest,p.keyId,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createAnchoredArchiveAuditor({registryId,readQuery,trustProvider,checkpointProvider}={}){
 if(typeof readQuery!=='function'||typeof trustProvider!=='function'||typeof checkpointProvider!=='function'||typeof registryId!=='string')throw new TypeError('Independent sources required');
 return Object.freeze({async audit(signal){
  try{
   if(signal?.aborted)return result('ARCHIVE_UNTRUSTED');
   const trust=await checkpointProvider(registryId,signal);
   const pin=trust?.pin,root=trust?.root,b=checkpointBytes(pin);
   if(signal?.aborted||!b||pin.registryId!==registryId||!Number.isSafeInteger(trust.minimumRevision)||trust.minimumRevision<1||pin.revision<trust.minimumRevision||
    root?.enabled!==true||root.revoked!==false||root.keyId!==pin.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
    typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature))return result('ARCHIVE_CHECKPOINT_UNTRUSTED');
   const key=createPublicKey(root.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||!verify(null,b,key,Buffer.from(pin.signature,'base64')))return result('ARCHIVE_CHECKPOINT_UNTRUSTED');
   const expected={count:pin.count,consumed:pin.consumed,digest:pin.digest,revision:pin.revision};
   const read=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(read?.rows)||read.rowCount!==read.rows.length||read.rows.length>MAX)return result('ARCHIVE_UNTRUSTED');
   const rows=JSON.parse(JSON.stringify(read.rows));
   const snapshot=archiveSnapshot(rows);
   if(snapshot.count!==expected.count||snapshot.consumed!==expected.consumed||snapshot.digest!==expected.digest)return result('ARCHIVE_CHECKPOINT_DIVERGENCE');
   const auditor=createForensicArchiveAuditor({registryId,trustProvider,readQuery:async()=>({rows,rowCount:rows.length})});
   const audit=await auditor.audit(signal);
   if(signal?.aborted||audit.status!=='ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW')return result('ARCHIVE_UNTRUSTED',{audit});
   return result('ANCHORED_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:expected.revision,checked:audit.checked,pending:audit.pending,digest:snapshot.digest});
  }catch(_){return result('ARCHIVE_UNTRUSTED');}
 }});
}
module.exports={archiveSnapshot,checkpointBytes,createAnchoredArchiveAuditor};
