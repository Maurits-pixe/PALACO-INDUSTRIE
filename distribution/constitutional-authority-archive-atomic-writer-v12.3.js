'use strict';
// Dedicated transaction client. No automatic retry after uncertain commit.
// Requires v12.3 SQL; all database reads use the locked connection.
const {createArchiveWriter}=require('./constitutional-authority-archive-writer-v12.0');
const LOCK='SELECT palaco_constauth_archive.lock_snapshot($1,$2::bigint,$3) AS locked';
const result=status=>Object.freeze({status,authorization:'DENY',go13:'HOLD',mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,maySynchronize:false,mayReconcile:false});
function createAtomicArchiveWriter({databaseId,registryId,connect,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider}={}){
 if(typeof databaseId!=='string'||!/^[A-Za-z0-9._-]{1,128}$/.test(databaseId)||typeof registryId!=='string'||!/^[a-z][a-z0-9._-]{2,79}$/.test(registryId)||[connect,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider].some(x=>typeof x!=='function'))throw new TypeError('Independent sources and dedicated transaction connection required');
 return Object.freeze({async append(entries,signal){
  let client,started=false,committing=false,discard=false;
  try{
   if(signal?.aborted||!Array.isArray(entries)||!entries.length||entries.length>10000)return result('APPEND_UNCONFIRMED');
   const history=structuredClone(entries),p=history.at(-1);
   if(p.databaseId!==databaseId||p.registryId!==registryId)return result('ARCHIVE_VERIFICATION_BLOCKED');
   client=await connect();
   await client.query('BEGIN ISOLATION LEVEL READ COMMITTED');started=true;
   await client.query("SET LOCAL lock_timeout='5s'");
   await client.query("SET LOCAL statement_timeout='10s'");
   await client.query("SET LOCAL idle_in_transaction_session_timeout='30s'");
   const lock=await client.query(LOCK,[registryId,p.checkpointRevision,p.checkpointHead]);
   if(signal?.aborted||lock.rowCount!==1||lock.rows[0].locked!==true)return result('ARCHIVE_VERIFICATION_BLOCKED');
   const query=q=>client.query(q.text,q.values);
   // v12.0 returns only a provisional result here; never expose it before COMMIT.
   const provisional=await createArchiveWriter({databaseId,registryId,archiveQuery:query,checkpointQuery:query,appendQuery:query,anchorProvider,witnessRootProvider,authorityRootProvider,archiveAnchorProvider,archiveWitnessRootProvider}).append(history,signal);
   if(signal?.aborted||provisional.status!=='ARCHIVE_CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW')return result('ARCHIVE_VERIFICATION_BLOCKED');
   committing=true;
   const commit=await client.query('COMMIT');
   started=false;committing=false;
   if(commit?.command!=='COMMIT'||signal?.aborted)return result('APPEND_UNCONFIRMED');
   return provisional;
  }catch(_){discard=true;return result('APPEND_UNCONFIRMED');}
  finally{
   if(client){
    if(started&&!committing){try{await client.query('ROLLBACK');}catch(_){discard=true;}}
    try{client.release(discard||committing);}catch(_){}
   }
  }
 }});
}
module.exports={LOCK,createAtomicArchiveWriter};
