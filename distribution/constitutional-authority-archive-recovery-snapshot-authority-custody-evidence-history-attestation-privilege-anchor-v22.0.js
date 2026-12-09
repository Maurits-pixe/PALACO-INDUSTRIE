'use strict';
// v22.0: signed completeness anchor for one constitutional privilege evidence scope.
// A separately maintained expected revision/digest is mandatory; a database
// snapshot or signature alone cannot establish freshness or historical succession.
const {createHash,createPublicKey,verify}=require('node:crypto');
const {SELECT:BASE,createHistoricalConstitutionalPrivilegeEvidenceAuditor}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-history-v21.9');
const SELECT=BASE.replace(' e.challenge AS evidence_challenge',` to_char(i.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS issued_at,
 to_char(i.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS expires_at,
 to_char(e.recorded_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS recorded_at,
 e.challenge AS evidence_challenge`);
if(SELECT===BASE)throw Error('Missing authority timestamp projection');
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/,REG=/^[a-z][a-z0-9._-]{2,79}$/;
const TIME=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/;
const hex=x=>typeof x==='string'&&HEX.test(x);
const fields=['challenge','database_id','registry_id','revision','head_digest','protocol','issued_at','expires_at','evidence_challenge','evidence_protocol','report_digest','report','recorded_at','valid_window','within_window'];
function canonical(v,depth=0){
 if(depth>32)throw Error('depth');
 if(v===null||typeof v==='string'||typeof v==='boolean'||Number.isSafeInteger(v))return JSON.stringify(v);
 if(Array.isArray(v))return '['+v.map(x=>canonical(x,depth+1)).join(',')+']';
 if(v&&typeof v==='object'&&Object.getPrototypeOf(v)===Object.prototype)return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canonical(v[k],depth+1)).join(',')+'}';
 throw Error('unsupported archive value');
}
function timestamp(v){
 if(typeof v!=='string'||!TIME.test(v)||!Number.isFinite(Date.parse(v))||new Date(Date.parse(v)).toISOString().slice(0,23)!==v.slice(0,23))throw Error('invalid timestamp');
 return BigInt(Date.parse(v))*1000n+BigInt(v.slice(23,26));
}
function snapshot(rows,databaseId,registryId){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||!Array.isArray(rows)||rows.length>10000)throw Error('scope or row limit');
 const h=createHash('sha256').update('PALACO-CONSTITUTIONAL-PRIVILEGE-EVIDENCE-V22.0\n').update(JSON.stringify([databaseId,registryId]));
 let previous='',bytes=0,pending=0,consumed=0,legacyCount=0,currentCount=0;
 for(const r of rows){
  if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||fields.some(k=>!Object.hasOwn(r,k))||r.database_id!==databaseId||r.registry_id!==registryId||!hex(r.challenge)||r.challenge<=previous||!hex(r.head_digest)||!['20.8','21.5'].includes(r.protocol)||r.valid_window!==true)throw Error('invalid archive identity');
  previous=r.challenge;
  const rev=typeof r.revision==='number'?r.revision:typeof r.revision==='string'&&/^[1-9][0-9]{0,4}$/.test(r.revision)?Number(r.revision):NaN;
  if(!Number.isSafeInteger(rev)||rev<1||rev>10000)throw Error('invalid revision');
  const start=timestamp(r.issued_at),end=timestamp(r.expires_at);
  if(end<=start||end-start>600000000n)throw Error('invalid window');
  if(r.evidence_challenge===null){
   if([r.evidence_protocol,r.report_digest,r.report,r.recorded_at,r.within_window].some(v=>v!==null))throw Error('partial evidence');
   pending++;
  }else{
   if(r.evidence_challenge!==r.challenge||r.evidence_protocol!==r.protocol||!hex(r.report_digest)||!r.report||typeof r.report!=='object'||Array.isArray(r.report)||r.report.protocol!==r.protocol||r.within_window!==true)throw Error('invalid evidence');
   const recorded=timestamp(r.recorded_at);
   if(recorded<start||recorded>=end)throw Error('recording outside window');
   consumed++;if(r.protocol==='20.8')legacyCount++;else currentCount++;
  }
  const b=canonical(fields.map(k=>k==='revision'?String(rev):r[k])),size=Buffer.byteLength(b);
  bytes+=size;if(size>140000||bytes>64*1024*1024)throw Error('archive budget');
  h.update(createHash('sha256').update(b).digest());
 }
 return Object.freeze({count:rows.length,pending,consumed,legacyCount,currentCount,digest:h.digest('hex')});
}
function checkpointBytes(p){
 if(!p||typeof p.databaseId!=='string'||!ID.test(p.databaseId)||typeof p.registryId!=='string'||!REG.test(p.registryId)||typeof p.keyId!=='string'||!ID.test(p.keyId)||!Number.isSafeInteger(p.revision)||p.revision<1||p.revision>10000||!hex(p.digest)||![p.count,p.pending,p.consumed,p.legacyCount,p.currentCount].every(n=>Number.isSafeInteger(n)&&n>=0&&n<=10000)||p.pending+p.consumed!==p.count||p.legacyCount+p.currentCount!==p.consumed)throw Error('invalid archive checkpoint');
 return Buffer.from(JSON.stringify(['PALACO-CONSTITUTIONAL-PRIVILEGE-EVIDENCE-CHECKPOINT-V22.0',p.databaseId,p.registryId,p.revision,p.count,p.pending,p.consumed,p.legacyCount,p.currentCount,p.digest,p.keyId,'DENY','HOLD']));
}
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createAnchoredConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider,pinProvider,trustProvider}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!REG.test(registryId)||[readQuery,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider,pinProvider,trustProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent archive anchor and trust providers required');
 return Object.freeze({async inspect(signal){
  try{
   if(signal?.aborted)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const scope={databaseId,registryId,signal},pin=structuredClone(await pinProvider(scope)),trust=structuredClone(await trustProvider(scope)),root=trust?.root;
   if(signal?.aborted||pin?.databaseId!==databaseId||pin.registryId!==registryId||trust?.databaseId!==databaseId||trust.registryId!==registryId||pin.revision!==trust.expectedRevision||pin.digest!==trust.expectedDigest||root?.enabled!==true||root.revoked!==false||root.keyId!==pin.keyId||typeof root.publicKeyPem!=='string'||root.publicKeyPem.length>4096||typeof pin.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(pin.signature)||Buffer.from(pin.signature,'base64').toString('base64')!==pin.signature)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const key=createPublicKey(root.publicKeyPem);
   if(key.asymmetricKeyType!=='ed25519'||!verify(null,checkpointBytes(pin),key,Buffer.from(pin.signature,'base64')))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const q=await readQuery({text:SELECT,values:[databaseId,registryId],signal});
   if(signal?.aborted||!Array.isArray(q?.rows)||q.rowCount!==q.rows.length||q.rows.length>10000)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
   const rows=[];let bytes=0;
   for(const row of q.rows){
    const b=canonical(row),size=Buffer.byteLength(b);bytes+=size;
    if(size>140000||bytes>64*1024*1024)return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');
    rows.push(JSON.parse(b));
   }
   const s=snapshot(rows,databaseId,registryId);
   if(['count','pending','consumed','legacyCount','currentCount','digest'].some(k=>s[k]!==pin[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE');
   const audit=await createHistoricalConstitutionalPrivilegeEvidenceAuditor({databaseId,registryId,readQuery:async()=>({rows:rows.map(({issued_at,expires_at,recorded_at,...r})=>r),rowCount:rows.length}),historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider}).inspect(signal);
   if(signal?.aborted||audit.status!=='HISTORICAL_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW'||audit.checked!==s.count||['pending','consumed','legacyCount','currentCount'].some(k=>audit[k]!==s[k]))return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{audit});
   return result('ANCHORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW',{revision:pin.revision,...s});
  }catch(_){return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_UNTRUSTED');}
 }});
}
module.exports={SELECT,snapshot,checkpointBytes,createAnchoredConstitutionalPrivilegeEvidenceAuditor};
