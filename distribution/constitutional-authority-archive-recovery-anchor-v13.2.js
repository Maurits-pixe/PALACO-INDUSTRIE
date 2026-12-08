'use strict';
// v13.2: bind the exact recovery registry snapshot, including original timestamps,
// to a separately provisioned expected revision and digest. No authorization.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {SELECT:BASE,createRecoveryRegistryAuditor}=require('./constitutional-authority-archive-recovery-readback-v13.1');
const SELECT=BASE.replace(' l.challenge,c.challenge AS challenge_key',` to_char(i.recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS intent_recorded_at,
 to_char(c.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS challenge_issued_at,
 to_char(c.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS challenge_expires_at,
 to_char(e.recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS receipt_recorded_at,
 l.challenge,c.challenge AS challenge_key`);
if(SELECT===BASE)throw Error('Recovery snapshot projection missing');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const TIME=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const hex=x=>typeof x==='string'&&HEX.test(x);
const fields=['signed_intent_digest','intent_key','attempt_id','intent_digest','database_id','registry_id','revision','envelope','intent_recorded_at','challenge','challenge_key','challenge_intent','observed_revision','observed_head_digest','challenge_issued_at','challenge_expires_at','valid_window','receipt_key','receipt_intent','receipt_digest','receipts','receipt_recorded_at','within_window'];
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported value');
}
function snapshot(rows){
 if(!Array.isArray(rows)||rows.length>10000)throw Error('row limit');
 const h=createHash('sha256').update('PALACO-RECOVERY-REGISTRY-SNAPSHOT-V13.2\n');
 let previous='',bytes=0;const intents=new Set(),challenges=new Set(),receipts=new Set();
 for(const row of rows){
  if(!row||!hex(row.signed_intent_digest)||(row.challenge!==null&&!hex(row.challenge)))throw Error('invalid identity');
  const order=row.signed_intent_digest+':'+(row.challenge??'');
  if(order<=previous)throw Error('row order');previous=order;
  for(const [field,key] of [['intent_recorded_at','intent_key'],['challenge_issued_at','challenge_key'],['challenge_expires_at','challenge_key'],['receipt_recorded_at','receipt_key']]){
   const t=row[field];if(row[key]===null?t!==null:typeof t!=='string'||!TIME.test(t)||!Number.isFinite(Date.parse(t)))throw Error('invalid timestamp');
  }
  if(row.intent_key!==null)intents.add(row.intent_key);
  if(row.challenge_key!==null)challenges.add(row.challenge_key);
  if(row.receipt_key!==null)receipts.add(row.receipt_key);
  const values=fields.map(k=>['revision','observed_revision'].includes(k)&&Number.isSafeInteger(row[k])?String(row[k]):row[k]);
  const b=canonical(values);bytes+=Buffer.byteLength(b);
  if(bytes>64*1024*1024)throw Error('snapshot limit');
  h.update(createHash('sha256').update(b).digest());
 }
 return Object.freeze({count:rows.length,intents:intents.size,challenges:challenges.size,consumed:receipts.size,digest:h.digest('hex')});
}
function checkpointBytes(p){
 if(!p||typeof p.databaseId!=='string'||!ID.test(p.databaseId)||typeof p.registryId!=='string'||!REG.test(p.registryId)||typeof p.keyId!=='string'||!ID.test(p.keyId)||!Number.isSafeInteger(p.revision)||p.revision<1||!hex(p.digest)||![p.count,p.intents,p.challenges,p.consumed].every(x=>Number.isSafeInteger(x)&&x>=0&&x<=10000)||p.intents>p.count||p.challenges>p.count||p.consumed>p.challenges)throw Error('invalid checkpoint');
 return Buffer.from(JSON.stringify(['PALACO-RECOVERY-REGISTRY-CHECKPOINT-V13.2',p.databaseId,p.registryId,p.revision,p.count,p.intents,p.challenges,p.consumed,p.digest,p.keyId,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createAnchoredRecoveryRegistryAuditor({databaseId,registryId,readQuery,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider,pinProvider,trustProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[readQuery,custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider,pinProvider,trustProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent checkpoint and historical trust adapters required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('RECOVERY_ANCHOR_UNTRUSTED');
   const scope={databaseId,registryId,signal},pin=structuredClone(await pinProvider(scope)),trust=structuredClone(await trustProvider(scope)),root=trust?.root;
   if(signal?.aborted||pin.databaseId!==databaseId||pin.registryId!==registryId||pin.revision!==trust.expectedRevision||pin.digest!==trust.expectedDigest||root?.enabled!==true||root.revoked!==false||root.keyId!==pin.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature)||Buffer.from(pin.signature,'base64').toString('base64')!==pin.signature)return result('RECOVERY_ANCHOR_UNTRUSTED');
   const key=createPublicKey(root.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||!verify(null,checkpointBytes(pin),key,Buffer.from(pin.signature,'base64')))return result('RECOVERY_ANCHOR_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>10000)return result('RECOVERY_ANCHOR_UNTRUSTED');
   const rows=structuredClone(r.rows),s=snapshot(rows);
   if(['count','intents','challenges','consumed','digest'].some(k=>s[k]!==pin[k]))return result('RECOVERY_ANCHOR_DIVERGENCE');
   const audit=await createRecoveryRegistryAuditor({databaseId,registryId,readQuery:async()=>({rows,rowCount:rows.length}),custodianRootProvider,observerRootProvider,historicalRecoveryAuditorProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW'||audit.checked!==s.count||audit.intents!==s.intents||audit.challenges!==s.challenges||audit.consumed!==s.consumed)return result('ANCHORED_RECOVERY_REGISTRY_BLOCKED',{audit});
   return result('ANCHORED_RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW',{revision:pin.revision,...s,audit});
  }catch(_){return result('RECOVERY_ANCHOR_UNTRUSTED');}
 }});
}
module.exports={SELECT,snapshot,checkpointBytes,createAnchoredRecoveryRegistryAuditor};
