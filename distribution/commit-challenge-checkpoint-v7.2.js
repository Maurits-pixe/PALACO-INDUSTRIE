'use strict';
// Read-only exact snapshot comparison against an externally trusted signed pin.
const {createHash,createPublicKey,verify}=require('node:crypto');
const HEX=/^[a-f0-9]{64}$/;
const MAX=10000;
const SELECT='SELECT i.challenge,i.binding,(c.challenge IS NOT NULL) AS consumed FROM palaco_commit_challenge.issued i LEFT JOIN palaco_commit_challenge.consumed c ON c.challenge=i.challenge AND c.binding=i.binding ORDER BY i.challenge COLLATE "C" LIMIT 10001';
const hash=b=>createHash('sha256').update(b).digest('hex');
function snapshot(rows){
 if(!Array.isArray(rows)||rows.length>MAX)return null;
 let prior='',consumed=0;const items=[];
 for(const r of rows){
  if(!r||typeof r.challenge!=='string'||!HEX.test(r.challenge)||r.challenge<=prior||
   typeof r.binding!=='string'||!HEX.test(r.binding)||typeof r.consumed!=='boolean')return null;
  prior=r.challenge;if(r.consumed)consumed++;
  items.push([r.challenge,r.binding,r.consumed]);
 }
 return Object.freeze({issued:items.length,consumed,digest:hash(JSON.stringify(['PALACO-CHALLENGE-SNAPSHOT-V7.2',items]))});
}
function checkpointBytes(p){
 if(!p||typeof p.registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(p.registryId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||!Number.isSafeInteger(p.issued)||p.issued<0||p.issued>MAX||
 !Number.isSafeInteger(p.consumed)||p.consumed<0||p.consumed>p.issued||
 typeof p.digest!=='string'||!HEX.test(p.digest))return null;
 return Buffer.from(JSON.stringify(['PALACO-CHALLENGE-CHECKPOINT-V7.2',p.registryId,p.revision,p.issued,p.consumed,p.digest,'DENY','HOLD']));
}
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function inspectCheckpoint({registryId,rows,pin,root,minimumRevision}={}){
 try{
  const s=snapshot(rows),b=checkpointBytes(pin);
  if(!s||!b||pin.registryId!==registryId||!Number.isSafeInteger(minimumRevision)||minimumRevision<1||pin.revision<minimumRevision||
   !root||root.enabled!==true||root.revoked!==false||typeof root.keyId!=='string'||!root.keyId||pin.keyId!==root.keyId||
   typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
   typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature))return result('CHECKPOINT_UNTRUSTED');
  const k=createPublicKey(root.publicKeyPem);
  if(k.asymmetricKeyType!=='ed25519'||!verify(null,b,k,Buffer.from(pin.signature,'base64')))return result('CHECKPOINT_UNTRUSTED');
  if(s.issued!==pin.issued||s.consumed!==pin.consumed||s.digest!==pin.digest)return result('CHECKPOINT_DIVERGENCE');
  return result('CHECKPOINT_MATCH_PENDING_HUMAN_REVIEW');
 }catch(_){return result('CHECKPOINT_UNTRUSTED');}
}
module.exports={SELECT,snapshot,checkpointBytes,inspectCheckpoint};
