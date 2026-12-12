'use strict';
// v11.5 constitutional archive read-only dual-witness checkpoint succession; external exact head required.
const {createHash,createPublicKey,verify}=require('node:crypto');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const ZERO='0'.repeat(64),MAX=10000;
const hex=x=>typeof x==='string'&&HEX.test(x);
const id=x=>typeof x==='string'&&ID.test(x);
const hash=x=>createHash('sha256').update(x).digest('hex');
function checkpointBytes(p){
 if(!p||typeof p.registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(p.registryId)||
 !id(p.databaseId)||!Number.isSafeInteger(p.checkpointRevision)||p.checkpointRevision<1||p.checkpointRevision>MAX||!hex(p.checkpointHead)||
 !Number.isSafeInteger(p.revision)||p.revision<1||p.revision>MAX||!hex(p.previousDigest)||!hex(p.archiveDigest)||
 !Number.isSafeInteger(p.count)||p.count<0||p.count>MAX||
 !Number.isSafeInteger(p.consumed)||p.consumed<0||p.consumed>p.count)return null;
 return Buffer.from(JSON.stringify(['PALACO-CONSTITUTIONAL-AUTHORITY-ARCHIVE-SUCCESSION-V11.5',p.databaseId,p.registryId,p.revision,p.checkpointRevision,p.checkpointHead,p.previousDigest,p.archiveDigest,p.count,p.consumed,'DENY','HOLD']));
}
function witnessBytes(p,w){
 const bytes=checkpointBytes(p);
 if(!bytes||!id(w?.identityId)||!id(w?.keyId))return null;
 return Buffer.from(JSON.stringify(['PALACO-CONSTITUTIONAL-AUTHORITY-ARCHIVE-WITNESS-V11.5',hash(bytes),w.identityId,w.keyId]));
}
function entryDigest(p){
 const bytes=checkpointBytes(p);
 if(!bytes||!Array.isArray(p.witnesses)||p.witnesses.length!==2)return null;
 const w=p.witnesses;
 if(!w.every(x=>witnessBytes(p,x)&&typeof x.signature==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x.signature))||w[0].identityId>=w[1].identityId)return null;
 return hash(JSON.stringify(['PALACO-CONSTITUTIONAL-AUTHORITY-ARCHIVE-ENTRY-V11.5',hash(bytes),w.map(x=>[x.identityId,x.keyId,x.signature])]));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
async function inspectSuccession({databaseId,registryId,entries,anchor,rootProvider,signal}={}){
 try{
  if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>MAX||
   typeof rootProvider!=='function'||anchor?.databaseId!==databaseId||anchor.registryId!==registryId||
   anchor.revision!==entries.length||!hex(anchor.digest))return result('SUCCESSION_UNTRUSTED');
  const history=structuredClone(entries),head=anchor.digest;
  let previous=ZERO,count=0,consumed=0,checkpointRevision=0,checkpointHead=ZERO;
  for(let i=0;i<history.length;i++){
   const p=history[i],digest=entryDigest(p);
   if(signal?.aborted||!digest||p.databaseId!==databaseId||p.registryId!==registryId||p.revision!==i+1||p.checkpointRevision<checkpointRevision||
    (p.checkpointRevision===checkpointRevision&&p.checkpointHead!==checkpointHead)||
    p.previousDigest!==previous||p.count<count||p.consumed<consumed)return result('SUCCESSION_DIVERGENCE');
   const keys=new Set();
   for(const w of p.witnesses){
    const root=await rootProvider({databaseId,registryId,revision:p.revision,identityId:w.identityId,keyId:w.keyId,signal});
    if(signal?.aborted||root?.enabled!==true||root.revoked!==false||
     root.identityId!==w.identityId||root.keyId!==w.keyId||
     typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096)return result('SUCCESSION_UNTRUSTED');
    const key=createPublicKey(root.publicKeyPem),fp=hash(key.export({format:'der',type:'spki'}));
    if(key.asymmetricKeyType!=='ed25519'||keys.has(fp)||!verify(null,witnessBytes(p,w),key,Buffer.from(w.signature,'base64')))return result('SUCCESSION_UNTRUSTED');
    keys.add(fp);
   }
   previous=digest;count=p.count;consumed=p.consumed;checkpointRevision=p.checkpointRevision;checkpointHead=p.checkpointHead;
  }
  if(previous!==head)return result('SUCCESSION_DIVERGENCE');
  const last=history.at(-1);
  return result('SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW',{revision:last.revision,headDigest:previous,archiveDigest:last.archiveDigest,checkpointRevision,checkpointHead,count,consumed});
 }catch(_){return result('SUCCESSION_UNTRUSTED');}
}
module.exports={ZERO,checkpointBytes,witnessBytes,entryDigest,inspectSuccession};
