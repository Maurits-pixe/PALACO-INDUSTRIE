'use strict';
// v19.9: dual independent historical attestation history custody evidence witnesses.
// Exact external head and historically valid roots are required.
// Counts alone cannot prove preservation of previous snapshot contents.
const {createHash,createPublicKey,verify}=require('node:crypto');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const ZERO='0'.repeat(64),MAX=10000;
const entryFields=['databaseId','registryId','revision','previousDigest','snapshotDigest','count','pending','consumed','legacyCount','currentCount','witnesses'];
const exact=(v,fields)=>v!==null&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k));
const hex=x=>typeof x==='string'&&HEX.test(x);
const id=x=>typeof x==='string'&&ID.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&Buffer.from(x,'base64').toString('base64')===x;
function checkpointBytes(p){
 if(!p||!id(p.databaseId)||typeof p.registryId!=='string'||!REG.test(p.registryId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||p.revision>MAX||
 !hex(p.previousDigest)||!hex(p.snapshotDigest)||
 ![p.count,p.pending,p.consumed,p.legacyCount,p.currentCount].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=MAX)||
 p.pending+p.consumed!==p.count||p.legacyCount+p.currentCount!==p.consumed)return null;
 return Buffer.from(JSON.stringify(['PALACO-ATTESTATION-HISTORY-CUSTODY-EVIDENCE-SUCCESSION-V19.9',p.databaseId,p.registryId,p.revision,p.previousDigest,p.snapshotDigest,p.count,p.pending,p.consumed,p.legacyCount,p.currentCount,'DENY','HOLD']));
}
function witnessBytes(p,w){
 const bytes=checkpointBytes(p);
 if(!bytes||!id(w?.identityId)||!id(w?.keyId))return null;
 return Buffer.from(JSON.stringify(['PALACO-ATTESTATION-HISTORY-CUSTODY-EVIDENCE-WITNESS-V19.9',hash(bytes),w.identityId,w.keyId]));
}
function entryDigest(p){
 const bytes=checkpointBytes(p);
 if(!bytes||!exact(p,entryFields)||!Array.isArray(p.witnesses)||p.witnesses.length!==2)return null;
 const w=p.witnesses;
 if(!w.every(x=>exact(x,['identityId','keyId','signature'])&&witnessBytes(p,x)&&sig(x.signature))||w[0].identityId>=w[1].identityId)return null;
 return hash(JSON.stringify(['PALACO-ATTESTATION-HISTORY-CUSTODY-EVIDENCE-ENTRY-V19.9',hash(bytes),w.map(x=>[x.identityId,x.keyId,x.signature])]));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
async function inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal}={}){
 try{
  if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>MAX||
   typeof rootProvider!=='function'||!id(databaseId)||typeof registryId!=='string'||!REG.test(registryId))return result('SUCCESSION_UNTRUSTED');
  const pin=structuredClone(anchor),history=[];let budget=0;
  for(const entry of entries){
   const json=JSON.stringify(entry);if(typeof json!=='string')return result('SUCCESSION_UNTRUSTED');
   const size=Buffer.byteLength(json);budget+=size;
   if(size>16384||budget>64*1024*1024)return result('SUCCESSION_UNTRUSTED');
   history.push(JSON.parse(json));
  }
  if(pin?.databaseId!==databaseId||pin.registryId!==registryId||pin.revision!==history.length||!hex(pin.digest))return result('SUCCESSION_UNTRUSTED');
  let previous=ZERO,count=0,pending=0,consumed=0,legacyCount=0,currentCount=0,total=0;
  const knownKeys=new Map(),keyOwners=new Map();
  for(let i=0;i<history.length;i++){
   const p=history[i],digest=entryDigest(p),size=Buffer.byteLength(JSON.stringify(p));
   total+=size;
   if(signal?.aborted||size>16384||total>64*1024*1024)return result('SUCCESSION_UNTRUSTED');
   if(!digest||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==i+1||
    p.previousDigest!==previous||p.count<count||p.consumed<consumed||p.legacyCount<legacyCount||p.currentCount<currentCount)return result('SUCCESSION_DIVERGENCE');
   const keys=new Set();
   for(const w of p.witnesses){
    const root=structuredClone(await rootProvider({databaseId,registryId,revision:p.revision,identityId:w.identityId,keyId:w.keyId,signal}));
    if(signal?.aborted||root?.enabled!==true||root.revoked!==false||
     root.identityId!==w.identityId||root.keyId!==w.keyId||
     typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)return result('SUCCESSION_UNTRUSTED');
    const key=createPublicKey(root.publicKeyPem),fp=hash(key.export({format:'der',type:'spki'}));
    const binding=JSON.stringify([w.identityId,w.keyId]);
    if(key.asymmetricKeyType!=='ed25519'||keys.has(fp)||
     (knownKeys.has(binding)&&knownKeys.get(binding)!==fp)||
     (keyOwners.has(fp)&&keyOwners.get(fp)!==w.identityId)||
     !verify(null,witnessBytes(p,w),key,Buffer.from(w.signature,'base64')))return result('SUCCESSION_UNTRUSTED');
    knownKeys.set(binding,fp);keyOwners.set(fp,w.identityId);keys.add(fp);
   }
   previous=digest;count=p.count;pending=p.pending;consumed=p.consumed;legacyCount=p.legacyCount;currentCount=p.currentCount;
  }
  if(previous!==pin.digest)return result('SUCCESSION_DIVERGENCE');
  return result('SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW',{revision:history.length,headDigest:previous,snapshotDigest:history.at(-1).snapshotDigest,count,pending,consumed,legacyCount,currentCount});
 }catch(_){return result('SUCCESSION_UNTRUSTED');}
}
module.exports={ZERO,checkpointBytes,witnessBytes,entryDigest,inspectSuccession};
