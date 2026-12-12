'use strict';
// v9.2: independent, non-authorizing reconstruction of stored evidence.
const {createHash}=require('node:crypto');
const {attestationBytes,verifyAttestation}=require('./forensic-succession-attestation-v8.6');
function reportDigest(report){
 const bytes=attestationBytes(report);
 if(!bytes||typeof report.signature!=='string'||!/^[A-Za-z0-9+/]{86}==$/.test(report.signature))throw new Error('invalid report');
 return createHash('sha256').update('PALACO-ATTESTATION-RECEIPT-V8.8\n').update(bytes).update(Buffer.from(report.signature,'base64')).digest('hex');
}
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function reverifyEvidence({report,receipt,databaseId,challenge,root}={}){
 try{
  if(!receipt||receipt.challenge!==challenge||receipt.database_id!==databaseId||
   verifyAttestation({report,databaseId,challenge,root}).status!=='ATTESTATION_MATCH_PENDING_HUMAN_REVIEW'||
   receipt.report_digest!==reportDigest(report))return result('EVIDENCE_UNTRUSTED');
  return result('EVIDENCE_REVERIFIED_PENDING_HUMAN_REVIEW');
 }catch(_){return result('EVIDENCE_UNTRUSTED');}
}
module.exports={reportDigest,reverifyEvidence};
