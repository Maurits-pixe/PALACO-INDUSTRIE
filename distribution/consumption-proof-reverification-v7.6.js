'use strict';
// v7.6 offline forensic verifier. Trust roots must come from outside the dossier.
const {createHash}=require('node:crypto');
const {observationBytes,assessCommitOutcome}=require('./commit-outcome-verification-v7.0');
const {inspectCheckpoint}=require('./commit-challenge-checkpoint-v7.2');
const hash=b=>createHash('sha256').update(b).digest('hex');
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function reverifyConsumption({dossier,record,registryId,observerRoots,checkpointRoot,minimumRevision}={}){
 try{
  const {expected,observations,pin,rows}=dossier;
  const bytes=observationBytes(expected);
  if(!bytes||!record||record.challenge!==expected.challenge)return result('PROOF_UNTRUSTED');
  const binding=hash(bytes);
  if(record.binding!==binding||record.checkpoint_digest!==pin.digest||
   String(record.checkpoint_revision)!==String(pin.revision))return result('PROOF_UNTRUSTED');
  if(assessCommitOutcome(expected,observations,observerRoots).status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW')return result('PROOF_UNTRUSTED');
  if(inspectCheckpoint({registryId,rows,pin,root:checkpointRoot,minimumRevision}).status!=='CHECKPOINT_MATCH_PENDING_HUMAN_REVIEW')return result('PROOF_UNTRUSTED');
  if(!rows.some(r=>r.challenge===expected.challenge&&r.binding===binding&&r.consumed===false))return result('PROOF_UNTRUSTED');
  const proof=hash(JSON.stringify(['PALACO-CONSUMPTION-PROOF-V7.5',binding,pin.digest,pin.revision,pin.keyId,pin.signature,observations.map(o=>[o.identityId,o.keyId,o.signature])]));
  if(record.proof_digest!==proof)return result('PROOF_UNTRUSTED');
  return result('PROOF_REVERIFIED_PENDING_HUMAN_REVIEW');
 }catch(_){return result('PROOF_UNTRUSTED');}
}
module.exports={reverifyConsumption};
