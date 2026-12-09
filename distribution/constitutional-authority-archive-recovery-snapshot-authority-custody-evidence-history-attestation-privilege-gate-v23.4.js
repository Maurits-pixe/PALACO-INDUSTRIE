'use strict';
// v23.4 draft: verified archive custody attestation gateway; requires v23.2/v23.3.
// Write adapters must resolve only after durable commit. Challenge consumption is atomic;
// current-head freshness at commit requires a subsequent shared-lock SQL migration.
// The independent pin is a trust obligation, not a proof of live source freshness.
const {randomBytes,createHash}=require('node:crypto');
const {createConstitutionalPrivilegeEvidenceCustodyReader}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-reader-v22.7');
const {attestationBytes,verifyAttestation}=require('./constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v23.0');
const ISSUE='SELECT challenge FROM palaco_privcustody_attestation.issue($1,$2,$3,$4::bigint,$5)';
const CONSUME='SELECT challenge,report_digest FROM palaco_privcustody_attestation.consume($1,$2,$3::jsonb)';
const READ_CHALLENGE=`SELECT i.database_id,i.registry_id,i.revision,i.head_digest,i.challenge,'23.0'::text AS protocol,(clock_timestamp()>=i.issued_at AND clock_timestamp()<i.expires_at) AS active, (e.challenge IS NOT NULL) AS consumed FROM palaco_privcustody_attestation.issued i LEFT JOIN palaco_privcustody_attestation.evidence e ON e.challenge=i.challenge WHERE i.challenge=$1 AND i.database_id=$2 AND i.registry_id=$3`;
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9._-]{1,128}$/;
const result=(status,extra={})=>Object.freeze({status,...extra,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
const one=r=>r?.rowCount===1&&Array.isArray(r.rows)&&r.rows.length===1;
function reportDigest(report){
 const bytes=attestationBytes(report);
 if(!bytes||typeof report.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(report.signature)||Buffer.from(report.signature,'base64').toString('base64')!==report.signature)throw new TypeError('Invalid attestation envelope');
 return createHash('sha256').update('PALACO-CONSTITUTIONAL-PRIVILEGE-EVIDENCE-CUSTODY-RECEIPT-V23.4\n').update(bytes).update(Buffer.from(report.signature,'base64')).digest('hex');
}
function createConstitutionalPrivilegeEvidenceGate({databaseId,registryId,readQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider,authorityRootProvider,challengeReadQuery,issueQuery,consumeQuery}={}){
 if(typeof databaseId!=='string'||!ID.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[readQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider,authorityRootProvider,challengeReadQuery,issueQuery,consumeQuery].some(x=>typeof x!=='function'))throw new TypeError('Independent custody, challenge, trust and durable query adapters required');
 const reader=createConstitutionalPrivilegeEvidenceCustodyReader({databaseId,registryId,readQuery,anchorProvider,rootProvider,historicalCheckpointProvider,historicalAuthorityRootProvider,protocolPolicyProvider});
 const matches=(i,challenge,head)=>i?.protocol==='23.0'&&i.challenge===challenge&&i.database_id===databaseId&&i.registry_id===registryId&&String(i.revision)===String(head.revision)&&i.head_digest===head.headDigest&&i.active===true&&i.consumed===false;
 const accepted=h=>h?.status==='STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW'&&Number.isSafeInteger(h.revision)&&h.revision>=1&&h.revision<=10000&&typeof h.headDigest==='string'&&HEX.test(h.headDigest);
 return Object.freeze({async issue(signal){
  let attempted=false,challenge;
  try{
   if(signal?.aborted)return result('ISSUE_BLOCKED');
   const head=await reader.inspect(signal);
   if(signal?.aborted||!accepted(head))return result('CHECKPOINT_BLOCKED');
   challenge=randomBytes(32).toString('hex');
   attempted=true;
   const r=await issueQuery({text:ISSUE,values:[challenge,databaseId,registryId,head.revision,head.headDigest],signal});
   if(signal?.aborted||!one(r)||r.rows[0].challenge!==challenge)return result('ISSUE_UNCONFIRMED',{challenge});
   const q=await challengeReadQuery({text:READ_CHALLENGE,values:[challenge,databaseId,registryId],signal});
   if(signal?.aborted||!one(q)||!matches(q.rows[0],challenge,head))return result('ISSUE_UNCONFIRMED',{challenge});
   return result('CHALLENGE_ISSUED',{protocol:'23.0',challenge,databaseId,registryId,revision:head.revision,headDigest:head.headDigest});
  }catch(_){return result(attempted?'ISSUE_UNCONFIRMED':'ISSUE_BLOCKED',attempted?{challenge}:{});}
 },async consume({challenge,report,signal}={}){
  let attempted=false,digest;
  try{
   if(signal?.aborted||typeof challenge!=='string'||!HEX.test(challenge))return result('ATTESTATION_BLOCKED');
   const json=JSON.stringify(report);
   if(typeof json!=='string'||Buffer.byteLength(json)>131072)return result('ATTESTATION_BLOCKED');
   const evidence=JSON.parse(json);
   if(evidence?.protocol!=='23.0'||typeof evidence?.keyId!=='string'||!ID.test(evidence.keyId)||evidence.challenge!==challenge)return result('ATTESTATION_BLOCKED');
   const head=await reader.inspect(signal);
   if(signal?.aborted||!accepted(head))return result('CHECKPOINT_BLOCKED');
   const q=await challengeReadQuery({text:READ_CHALLENGE,values:[challenge,databaseId,registryId],signal});
   if(signal?.aborted||!one(q))return result('CHALLENGE_BLOCKED');
   const i=structuredClone(q.rows[0]);
   if(!matches(i,challenge,head))return result('CHALLENGE_BLOCKED');
   const root=await authorityRootProvider({databaseId,registryId,revision:head.revision,headDigest:head.headDigest,keyId:evidence.keyId,protocol:'23.0',signal});
   if(signal?.aborted||verifyAttestation({report:evidence,databaseId,registryId,revision:head.revision,headDigest:head.headDigest,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW')return result('ATTESTATION_BLOCKED');
   digest=reportDigest(evidence);
   attempted=true;
   const r=await consumeQuery({text:CONSUME,values:[challenge,digest,json],signal});
   if(signal?.aborted||!one(r)||r.rows[0].challenge!==challenge||r.rows[0].report_digest!==digest)return result('CONSUMPTION_UNCONFIRMED',{challenge,reportDigest:digest});
   return result('CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW',{protocol:'23.0',challenge,reportDigest:digest,revision:head.revision,headDigest:head.headDigest});
  }catch(_){return result(attempted?'CONSUMPTION_UNCONFIRMED':'ATTESTATION_BLOCKED',attempted?{challenge,reportDigest:digest}:{});}
 }});
}
module.exports={ISSUE,CONSUME,READ_CHALLENGE,reportDigest,createConstitutionalPrivilegeEvidenceGate};
