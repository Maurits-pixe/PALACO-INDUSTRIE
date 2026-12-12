'use strict';
const {randomBytes,createHash}=require('node:crypto');
const {observationBytes,assessCommitOutcome}=require('./commit-outcome-verification-v7.0');
const ISSUE='INSERT INTO palaco_commit_challenge.issued(challenge,binding) VALUES($1,$2) RETURNING challenge,binding';
const CONSUME='INSERT INTO palaco_commit_challenge.consumed(challenge,binding) SELECT challenge,binding FROM palaco_commit_challenge.issued WHERE challenge=$1 AND binding=$2 ON CONFLICT(challenge) DO NOTHING RETURNING challenge,binding';
const digest=b=>createHash('sha256').update(b).digest('hex');
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function confirmed(r,c,b){return r?.rowCount===1&&Array.isArray(r.rows)&&r.rows.length===1&&r.rows[0].challenge===c&&r.rows[0].binding===b;}
function createChallengeRegistry({issueQuery,consumeQuery,rootProvider}={}){
 if(typeof issueQuery!=='function'||typeof consumeQuery!=='function'||issueQuery===consumeQuery||typeof rootProvider!=='function')throw new TypeError('Separate restricted adapters required');
 return Object.freeze({
 async issue(target,signal){
  try{
   if(signal?.aborted)return result('CHALLENGE_UNCONFIRMED');
   const expected=Object.freeze({namespace:target.namespace,ordinal:target.ordinal,intentSequence:target.intentSequence,ticketDigest:target.ticketDigest,intentEntryDigest:target.intentEntryDigest,challenge:randomBytes(32).toString('hex')});
   const bytes=observationBytes(expected);
   if(!bytes)return result('CHALLENGE_UNCONFIRMED');
   const binding=digest(bytes);
   const r=await issueQuery({text:ISSUE,values:[expected.challenge,binding],signal});
   if(signal?.aborted||!confirmed(r,expected.challenge,binding))return result('CHALLENGE_UNCONFIRMED');
   return Object.freeze({...result('CHALLENGE_ISSUED_NON_AUTHORIZING'),expected});
  }catch(_){return result('CHALLENGE_UNCONFIRMED');}
 },
 async consume(target,observations,signal){
  try{
   if(signal?.aborted)return result('COMMIT_UNCONFIRMED');
   const expected=Object.freeze({namespace:target.namespace,ordinal:target.ordinal,intentSequence:target.intentSequence,ticketDigest:target.ticketDigest,intentEntryDigest:target.intentEntryDigest,challenge:target.challenge});
   const bytes=observationBytes(expected);
   if(!bytes)return result('COMMIT_UNCONFIRMED');
   const roots=await rootProvider(expected.namespace,signal);
   if(signal?.aborted||assessCommitOutcome(expected,observations,roots).status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW')return result('COMMIT_UNCONFIRMED');
   const binding=digest(bytes);
   const r=await consumeQuery({text:CONSUME,values:[expected.challenge,binding],signal});
   if(signal?.aborted||!confirmed(r,expected.challenge,binding))return result('COMMIT_UNCONFIRMED');
   return result('COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
  }catch(_){return result('COMMIT_UNCONFIRMED');}
 }
 });
}
module.exports={ISSUE,CONSUME,createChallengeRegistry};
