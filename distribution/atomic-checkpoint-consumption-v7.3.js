'use strict';
// Dedicated pg client required; caller must not share it with other transactions.
// External trust providers must be independently controlled.
const {createHash}=require('node:crypto');
const {observationBytes,assessCommitOutcome}=require('./commit-outcome-verification-v7.0');
const {SELECT,inspectCheckpoint}=require('./commit-challenge-checkpoint-v7.2');
const {CONSUME}=require('./commit-challenge-v7.1');
const LOCK='LOCK TABLE palaco_commit_challenge.issued, palaco_commit_challenge.consumed IN SHARE ROW EXCLUSIVE MODE';
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createAtomicCheckpointGate({registryId,connect,checkpointProvider,rootProvider}={}){
 if(typeof registryId!=='string'||typeof connect!=='function'||typeof checkpointProvider!=='function'||typeof rootProvider!=='function')throw new TypeError('Dedicated transaction and independent trust required');
 return Object.freeze({async consume(target,observations,signal){
  let client,started=false,committing=false,discard=false;
  try{
   if(signal?.aborted)return result('COMMIT_UNCONFIRMED');
   const expected=Object.freeze({namespace:target.namespace,ordinal:target.ordinal,intentSequence:target.intentSequence,ticketDigest:target.ticketDigest,intentEntryDigest:target.intentEntryDigest,challenge:target.challenge});
   const bytes=observationBytes(expected);
   if(!bytes)return result('COMMIT_UNCONFIRMED');
   const roots=await rootProvider(expected.namespace,signal);
   if(signal?.aborted||assessCommitOutcome(expected,observations,roots).status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW')return result('COMMIT_UNCONFIRMED');
   const trust=await checkpointProvider(registryId,signal);
   if(signal?.aborted||!trust)return result('COMMIT_UNCONFIRMED');
   client=await connect();
   await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');started=true;
   await client.query("SET LOCAL lock_timeout = '5s'");
   await client.query("SET LOCAL statement_timeout = '10s'");
   await client.query(LOCK);
   const read=await client.query(SELECT);
   if(signal?.aborted||!Array.isArray(read?.rows)||read.rowCount!==read.rows.length||
    inspectCheckpoint({registryId,rows:read.rows,pin:trust.pin,root:trust.root,minimumRevision:trust.minimumRevision}).status!=='CHECKPOINT_MATCH_PENDING_HUMAN_REVIEW')return result('CHECKPOINT_BLOCKED');
   const binding=createHash('sha256').update(bytes).digest('hex');
   const written=await client.query(CONSUME,[expected.challenge,binding]);
   if(signal?.aborted||written?.rowCount!==1||written.rows?.length!==1||written.rows[0].challenge!==expected.challenge||written.rows[0].binding!==binding)return result('COMMIT_UNCONFIRMED');
   committing=true;
   await client.query('COMMIT');started=false;
   return result(signal?.aborted?'COMMIT_UNCONFIRMED':'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
  }catch(_){discard=true;return result('COMMIT_UNCONFIRMED');}
  finally{
   if(client){
    if(started&&!committing){try{await client.query('ROLLBACK');}catch(_){discard=true;}}
    if(started&&committing)discard=true;
    try{client.release(discard);}catch(_){}
   }
  }
 }});
}
module.exports={LOCK,createAtomicCheckpointGate};
