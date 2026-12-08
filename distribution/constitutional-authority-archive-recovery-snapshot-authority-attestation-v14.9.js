'use strict';
// v14.9: versioned post-atomic snapshot custody privilege observation, not proof of database provenance or authorization.
const {createPublicKey,verify}=require('node:crypto');
const {assess}=require('./constitutional-authority-archive-recovery-snapshot-privilege-drift-v14.8');
const ID=/^[A-Za-z0-9._-]{1,128}$/,HEX=/^[a-f0-9]{64}$/;
function attestationBytes(p){
 if(!p||p.protocol!=='14.9'||typeof p.databaseId!=='string'||!ID.test(p.databaseId)||typeof p.keyId!=='string'||!ID.test(p.keyId)||
 typeof p.registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(p.registryId)||!Number.isSafeInteger(p.revision)||p.revision<1||p.revision>10000||typeof p.headDigest!=='string'||!HEX.test(p.headDigest)||typeof p.challenge!=='string'||!HEX.test(p.challenge)||!Array.isArray(p.rows)||p.rows.length!==5)return null;
 const fields=['rolname','elevated','membership','usage','create_schema','read_table','insert_table','extra_table','read_column','insert_column','execute_fn','owner','definer','unexpected_execute','unexpected_table_acl','unexpected_column_acl','unexpected_schema_acl','config','readable_columns'];
 if(p.rows.some(r=>!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||fields.some(k=>!Object.hasOwn(r,k))))return null;
 const rows=p.rows.map(r=>fields.map(k=>r[k]));
 for(const r of rows){
  if(typeof r[0]!=='string'||!ID.test(r[0])||typeof r[11]!=='string'||!ID.test(r[11])||![...r.slice(1,11),...r.slice(12,17)].every(v=>typeof v==='boolean')||
   !Array.isArray(r[17])||r[17].length>16||!r[17].every(v=>typeof v==='string'&&v.length<=1024)||!Array.isArray(r[18])||r[18].length>64||!r[18].every(v=>typeof v==='string'&&/^[a-z_][a-z0-9_]{0,62}$/.test(v))||new Set(r[18]).size!==r[18].length)return null;
  r[18]=r[18].slice().sort();
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return Buffer.from(JSON.stringify(['PALACO-SNAPSHOT-CUSTODY-AUTHORITY-ATTESTATION-V14.9',p.protocol,p.databaseId,p.registryId,p.revision,p.headDigest,p.challenge,p.keyId,rows,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function verifyAttestation({report,databaseId,registryId,revision,headDigest,challenge,root}={}){
 try{
  report=structuredClone(report);
  root=structuredClone(root);
  const b=attestationBytes(report);
  if(!b||report.databaseId!==databaseId||report.registryId!==registryId||report.revision!==revision||report.headDigest!==headDigest||report.challenge!==challenge||root?.enabled!==true||root.revoked!==false||
   root.keyId!==report.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
   typeof report.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(report.signature)||Buffer.from(report.signature,'base64').toString('base64')!==report.signature)return result('ATTESTATION_UNTRUSTED');
  const key=createPublicKey(root.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||!verify(null,b,key,Buffer.from(report.signature,'base64')))return result('ATTESTATION_UNTRUSTED');
  const audit=assess(report.rows);
  return result(audit.status==='PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW'?'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW':'ATTESTATION_BLOCKED',{audit});
 }catch(_){return result('ATTESTATION_UNTRUSTED');}
}
module.exports={attestationBytes,verifyAttestation};
