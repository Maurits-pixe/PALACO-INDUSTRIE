'use strict';
// v23.7: signed five-principal constitutional privilege evidence custody observations, not proof of database
// provenance, function-body integrity, challenge consumption or authorization.
const {createPublicKey,verify}=require('node:crypto');
const {assess}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-drift-v23.6');
const ID=/^[A-Za-z0-9._-]{1,128}$/,HEX=/^[a-f0-9]{64}$/;
const fields=['rolname','elevated','membership','usage','create_schema','read_table','insert_table','extra_table','read_column','insert_column','execute_fn','owner','definer','durable_table','guard_shape','unexpected_execute','unexpected_table_acl','unexpected_column_acl','unexpected_schema_acl','config','readable_columns'];
const envelope=['protocol','databaseId','registryId','revision','headDigest','challenge','keyId','rows'];
const id=v=>typeof v==='string'&&ID.test(v);
const hex=v=>typeof v==='string'&&HEX.test(v);
function attestationBytes(p){
 if(!p||typeof p!=='object'||Array.isArray(p)||envelope.some(k=>!Object.hasOwn(p,k))||Object.keys(p).some(k=>!envelope.includes(k)&&k!=='signature')||
 p.protocol!=='23.7'||!id(p.databaseId)||!id(p.keyId)||typeof p.registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(p.registryId)||
 !Number.isSafeInteger(p.revision)||p.revision<1||p.revision>10000||!hex(p.headDigest)||!hex(p.challenge)||!Array.isArray(p.rows)||p.rows.length!==5)return null;
 const rows=[],seen=new Set();
 for(const r of p.rows){
  if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||fields.some(k=>!Object.hasOwn(r,k)))return null;
  if(!id(r.rolname)||!id(r.owner)||seen.has(r.rolname))return null;
  seen.add(r.rolname);
  if(fields.filter(k=>!['rolname','owner','config','readable_columns'].includes(k)).some(k=>typeof r[k]!=='boolean'))return null;
  if(!Array.isArray(r.config)||r.config.length>16||!r.config.every(v=>typeof v==='string'&&v.length<=1024))return null;
  if(!Array.isArray(r.readable_columns)||r.readable_columns.length>64||!r.readable_columns.every(v=>typeof v==='string'&&/^[a-z_][a-z0-9_]{0,62}$/.test(v))||new Set(r.readable_columns).size!==r.readable_columns.length)return null;
  rows.push(fields.map(k=>k==='readable_columns'?r[k].slice().sort():r[k]));
 }
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return Buffer.from(JSON.stringify(['PALACO-CONSTITUTIONAL-PRIVILEGE-EVIDENCE-CUSTODY-ATTESTATION-V23.7',p.protocol,p.databaseId,p.registryId,p.revision,p.headDigest,p.challenge,p.keyId,rows,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function verifyAttestation({report,databaseId,registryId,revision,headDigest,challenge,root}={}){
 try{
  if(!report||!root)return result('ATTESTATION_UNTRUSTED');
  const json=JSON.stringify(report);
  if(typeof json!=='string'||Buffer.byteLength(json)>131072)return result('ATTESTATION_UNTRUSTED');
  report=JSON.parse(json);
  root=structuredClone(root);
  const bytes=attestationBytes(report);
  if(!bytes||report.databaseId!==databaseId||report.registryId!==registryId||report.revision!==revision||report.headDigest!==headDigest||report.challenge!==challenge||
   root.enabled!==true||root.revoked!==false||root.keyId!==report.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||
   typeof report.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(report.signature)||Buffer.from(report.signature,'base64').toString('base64')!==report.signature)return result('ATTESTATION_UNTRUSTED');
  const key=createPublicKey(root.publicKeyPem);
  if(key.asymmetricKeyType!=='ed25519'||!verify(null,bytes,key,Buffer.from(report.signature,'base64')))return result('ATTESTATION_UNTRUSTED');
  const audit=assess(report.rows);
  return result(audit.status==='PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW'?'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW':'ATTESTATION_BLOCKED',{audit});
 }catch(_){return result('ATTESTATION_UNTRUSTED');}
}
module.exports={attestationBytes,verifyAttestation};
