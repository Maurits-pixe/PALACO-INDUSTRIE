'use strict';
// Dedicated pg client required; caller must not share it with other transactions.
// External trust providers must be independently controlled.
const {createHash}=require('node:crypto');
const {observationBytes,assessCommitOutcome}=require('./commit-outcome-verification-v7.0');
const {SELECT,inspectCheckpoint}=require('./commit-challenge-checkpoint-v7.2');
const CONSUME='SELECT challenge,binding FROM palaco_commit_challenge.consume_with_dossier($1,$2,$3,$4::bigint,$5,$6::jsonb)';
const LOCK='SELECT palaco_commit_challenge.lock_for_gate()';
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
   observations=JSON.parse(JSON.stringify(observations));
   const roots=await rootProvider(expected.namespace,signal);
   if(signal?.aborted||assessCommitOutcome(expected,observations,roots).status!=='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW')return result('COMMIT_UNCONFIRMED');
   const trust=JSON.parse(JSON.stringify(await checkpointProvider(registryId,signal)));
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
   const proofDigest=createHash('sha256').update(JSON.stringify(['PALACO-CONSUMPTION-PROOF-V7.5',binding,trust.pin.digest,trust.pin.revision,trust.pin.keyId,trust.pin.signature,observations.map(o=>[o.identityId,o.keyId,o.signature])])).digest('hex');
   const dossier=JSON.stringify({expected,observations:observations.map(o=>({...expected,identityId:o.identityId,keyId:o.keyId,status:o.status,signature:o.signature})),pin:trust.pin,rows:read.rows.map(r=>({challenge:r.challenge,binding:r.binding,consumed:r.consumed}))});
   if(Buffer.byteLength(dossier)>4194304)return result('COMMIT_UNCONFIRMED');
   const written=await client.query(CONSUME,[expected.challenge,binding,trust.pin.digest,trust.pin.revision,proofDigest,dossier]);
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
module.exports={LOCK,CONSUME,createAtomicCheckpointGate};
