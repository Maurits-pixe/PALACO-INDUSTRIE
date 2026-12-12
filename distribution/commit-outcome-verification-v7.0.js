'use strict';
// Read-only positive commit evidence. Absence never proves rollback.
const {createHash,createPublicKey,verify}=require('node:crypto');
const HEX=/^[a-f0-9]{64}$/;
const NS=/^[a-z][a-z0-9._-]{2,79}$/;
const VERSION='PALACO-OUTBOX-COMMIT-OBSERVATION-V7.0';
function valid(x){
 return x&&typeof x.namespace==='string'&&NS.test(x.namespace)&&
 Number.isSafeInteger(x.ordinal)&&x.ordinal>0&&
 Number.isSafeInteger(x.intentSequence)&&x.intentSequence>0&&
 [x.ticketDigest,x.intentEntryDigest,x.challenge].every(v=>typeof v==='string'&&HEX.test(v));
}
function observationBytes(x){
 if(!valid(x))return null;
 return Buffer.from(JSON.stringify([VERSION,x.namespace,x.ordinal,x.intentSequence,
 x.ticketDigest,x.intentEntryDigest,x.challenge,'PRESENT','DENY','HOLD']));
}
function assessCommitOutcome(expected,observations,roots){
 const result=(status)=>Object.freeze({status,authorization:'DENY',go13:'HOLD',
 mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,
 mayInstall:false,maySynchronize:false,mayReconcile:false});
 try{
  const bytes=observationBytes(expected);
  if(!bytes||!Array.isArray(observations)||observations.length!==2||
   !Array.isArray(roots)||roots.length!==2)return result('COMMIT_UNCONFIRMED');
  const fingerprints=new Set(),ids=new Set();
  for(let i=0;i<2;i++){
   const root=roots[i],o=observations[i];
   if(!root||root.enabled!==true||root.revoked!==false||
    typeof root.identityId!=='string'||!root.identityId||
    typeof root.keyId!=='string'||!root.keyId||
    typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
    !o||o.identityId!==root.identityId||o.keyId!==root.keyId||
    o.status!=='PRESENT'||typeof o.signature!=='string'||
    !/^[A-Za-z0-9+/]{86}==$/.test(o.signature))
    return result('COMMIT_UNCONFIRMED');
   const observed=observationBytes(o);
   if(!observed||!bytes.equals(observed))return result('COMMIT_UNCONFIRMED');
   const key=createPublicKey(root.publicKeyPem);
   const fingerprint=createHash('sha256').update(key.export({type:'spki',format:'der'})).digest('hex');
   if(key.asymmetricKeyType!=='ed25519'||fingerprints.has(fingerprint)||
    ids.has(root.identityId)||!verify(null,bytes,key,Buffer.from(o.signature,'base64')))
    return result('COMMIT_UNCONFIRMED');
   fingerprints.add(fingerprint);ids.add(root.identityId);
  }
  return result('COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
 }catch(_){return result('COMMIT_UNCONFIRMED');}
}
module.exports={observationBytes,assessCommitOutcome};
