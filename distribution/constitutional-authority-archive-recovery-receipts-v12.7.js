'use strict';
// v12.7: signed intent custody and challenge-bound independent recovery observations.
// Signatures attest claims, not storage durability. External custody and freshness remain required.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {intentDigest}=require('./constitutional-authority-archive-commit-recovery-v12.6');
const {entryDigest}=require('./constitutional-authority-archive-succession-v11.5');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const hex=x=>typeof x==='string'&&HEX.test(x);
const id=x=>typeof x==='string'&&ID.test(x);
const rev=x=>Number.isSafeInteger(x)&&x>=1&&x<=10000;
const sig=x=>typeof x==='string'&&/^[A-Za-z0-9+/]{86}==$/.test(x)&&Buffer.from(x,'base64').toString('base64')===x;
const hash=x=>createHash('sha256').update(x).digest('hex');
function intentBytes(e){
 const p=e?.checkpoint;
 if(!p||!id(e.custodianId)||!id(e.keyId)||!hex(e.attemptId)||!hex(e.intentDigest)||intentDigest(p)!==e.intentDigest||Buffer.byteLength(JSON.stringify(p))>16384)throw new TypeError('Invalid intent envelope');
 return Buffer.from(JSON.stringify(['PALACO-SIGNED-ARCHIVE-INTENT-V12.7',p.databaseId,p.registryId,p.revision,e.attemptId,e.intentDigest,entryDigest(p),e.custodianId,e.keyId,'DENY','HOLD']));
}
function signedIntentDigest(e){
 if(!sig(e.signature))throw new TypeError('Invalid signature');
 return hash(Buffer.concat([Buffer.from('PALACO-SIGNED-ARCHIVE-INTENT-DIGEST-V12.7\n'),intentBytes(e),Buffer.from(e.signature,'base64')]));
}
function receiptBytes(r){
 if(!r||!id(r.databaseId)||typeof r.registryId!=='string'||!REG.test(r.registryId)||!rev(r.revision)||!rev(r.observedRevision)||r.observedRevision<r.revision||
 !hex(r.entryDigest)||!hex(r.observedHeadDigest)||!hex(r.intentDigest)||!hex(r.signedIntentDigest)||!hex(r.challenge)||!id(r.observerId)||!id(r.keyId)||r.status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW')throw new TypeError('Invalid recovery receipt');
 return Buffer.from(JSON.stringify(['PALACO-ARCHIVE-RECOVERY-RECEIPT-V12.7',r.databaseId,r.registryId,r.revision,r.entryDigest,r.intentDigest,r.signedIntentDigest,r.challenge,r.observedRevision,r.observedHeadDigest,r.observerId,r.keyId,r.status,'DENY','HOLD']));
}
function verifyKey(root,identity,keyId,bytes,signature){
 if(!root||root.enabled!==true||root.revoked!==false||root.identityId!==identity||root.keyId!==keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||!sig(signature))return null;
 const key=createPublicKey(root.publicKeyPem);
 if(key.asymmetricKeyType!=='ed25519'||!verify(null,bytes,key,Buffer.from(signature,'base64')))return null;
 return hash(key.export({format:'der',type:'spki'}));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
async function verifyRecoveryReceipts({envelope,expected,receipts,custodianRootProvider,observerRootProvider,recoveryAuditor,signal}={}){
 try{
  if(signal?.aborted||!Array.isArray(receipts)||receipts.length!==2||[custodianRootProvider,observerRootProvider].some(x=>typeof x!=='function')||typeof recoveryAuditor?.inspect!=='function')return result('RECOVERY_RECEIPTS_UNTRUSTED');
  const e=structuredClone(envelope),x=structuredClone(expected),rs=structuredClone(receipts),p=e.checkpoint;
  const bytes=intentBytes(e),digest=signedIntentDigest(e);
  if(p.databaseId!==x.databaseId||p.registryId!==x.registryId||p.revision!==x.revision||e.attemptId!==x.attemptId||e.intentDigest!==x.intentDigest||digest!==x.signedIntentDigest||!hex(x.challenge))return result('RECOVERY_RECEIPTS_UNTRUSTED');
  const scope={databaseId:p.databaseId,registryId:p.registryId,revision:p.revision,signal};
  const root=await custodianRootProvider({...scope,identityId:e.custodianId,keyId:e.keyId});
  const fp=verifyKey(root,e.custodianId,e.keyId,bytes,e.signature);
  if(signal?.aborted||!fp)return result('RECOVERY_RECEIPTS_UNTRUSTED');
  const fingerprints=new Set([fp]),identities=new Set([e.custodianId]);
  for(const r of rs){
   const rb=receiptBytes(r);
   if(signal?.aborted||r.databaseId!==p.databaseId||r.registryId!==p.registryId||r.revision!==p.revision||r.entryDigest!==entryDigest(p)||r.intentDigest!==e.intentDigest||r.signedIntentDigest!==digest||r.challenge!==x.challenge||r.observedRevision!==x.observedRevision||r.observedHeadDigest!==x.observedHeadDigest||identities.has(r.observerId))return result('RECOVERY_RECEIPTS_UNTRUSTED');
   const witness=await observerRootProvider({...scope,identityId:r.observerId,keyId:r.keyId,observedRevision:r.observedRevision});
   const fingerprint=verifyKey(witness,r.observerId,r.keyId,rb,r.signature);
   if(signal?.aborted||!fingerprint||fingerprints.has(fingerprint))return result('RECOVERY_RECEIPTS_UNTRUSTED');
   fingerprints.add(fingerprint);identities.add(r.observerId);
  }
  const audit=await recoveryAuditor.inspect(e.intentDigest,signal);
  if(signal?.aborted||audit?.status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW'||audit.intentDigest!==e.intentDigest||audit.revision!==p.revision||audit.entryDigest!==entryDigest(p)||audit.observedRevision!==x.observedRevision||audit.observedHeadDigest!==x.observedHeadDigest)return result('RECOVERY_RECEIPTS_DIVERGENCE');
  return result('RECOVERY_RECEIPTS_VERIFIED_PENDING_HUMAN_REVIEW',{intentDigest:e.intentDigest,signedIntentDigest:digest,revision:p.revision,entryDigest:audit.entryDigest,observedRevision:audit.observedRevision,observedHeadDigest:audit.observedHeadDigest});
 }catch(_){return result('RECOVERY_RECEIPTS_UNTRUSTED');}
}
module.exports={intentBytes,signedIntentDigest,receiptBytes,verifyRecoveryReceipts};
