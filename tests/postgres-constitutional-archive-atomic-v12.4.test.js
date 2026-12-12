'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const constitution=require('../distribution/attestation-checkpoint-succession-v9.7');
const archive=require('../distribution/constitutional-authority-archive-succession-v11.5');
const {INSERT:CP_INSERT}=require('../distribution/attestation-checkpoint-writer-v10.2');
const {SELECT:ARCHIVE_SELECT}=require('../distribution/constitutional-authority-archive-continuity-v11.3');
const {snapshot}=require('../distribution/constitutional-authority-archive-anchor-v11.4');
const {createAtomicArchiveWriter,LOCK}=require('../distribution/constitutional-authority-archive-atomic-writer-v12.3');
const {INSERT}=require('../distribution/constitutional-authority-archive-writer-v12.0');
const {SELECT}=require('../distribution/constitutional-authority-archive-reader-v12.1');
const {ISSUE,CONSUME,reportDigest}=require('../distribution/constitutional-authority-gate-v10.9');
const {attestationBytes}=require('../distribution/attestation-succession-authority-attestation-v10.6');
const {inspectPrivileges}=require('../distribution/attestation-succession-privilege-drift-v10.5');
function keys(prefix){
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:prefix+'-'+i,keyId:prefix+'-key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 return {pairs,roots,lookup:async q=>roots.find(r=>r.identityId===q.identityId)};
}
function signed(p,protocol,k){
 return {...p,witnesses:k.roots.map((r,i)=>{
  const w={identityId:r.identityId,keyId:r.keyId};
  return {...w,signature:sign(null,protocol.witnessBytes(p,w),k.pairs[i].privateKey).toString('base64')};
 })};
}
test('v12.4 real authority evidence, atomic archive lock, rollback and lost commit acknowledgement',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),writer=await connect(),issuer=await connect(),consumer=await connect(),reader=await connect(),cpWriter=await connect();
  const migrate=async file=>admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  if(!(await admin.query("SELECT to_regclass('palaco_attestation_succession.checkpoints') AS t")).rows[0].t)
   for(const f of ['attestation-checkpoint-succession-v10.0.sql','attestation-succession-authority-v10.1.sql'])await migrate(f);
  if(!(await admin.query("SELECT to_regclass('palaco_constitutional_authority.issued') AS t")).rows[0].t)
   for(const f of ['constitutional-authority-evidence-v10.7.sql','constitutional-authority-isolation-v10.8.sql','constitutional-authority-atomic-continuity-v11.0.sql'])await migrate(f);
  if(!(await admin.query("SELECT to_regclass('palaco_constauth_archive.checkpoints') AS t")).rows[0].t)
   for(const f of ['constitutional-authority-archive-succession-v11.8.sql','constitutional-authority-archive-isolation-v11.9.sql'])await migrate(f);
  await migrate('constitutional-authority-archive-atomic-v12.3.sql');
  for(const [c,role] of [[writer,'palaco_archive_writer_v119'],[issuer,'palaco_constauth_issuer_v108'],[consumer,'palaco_constauth_consumer_v108'],[reader,'palaco_archive_reader_v119'],[cpWriter,'palaco_attestation_writer_v101']])await c.query('SET ROLE '+role);
  const registryId='palaco.ci.'+randomBytes(8).toString('hex'),databaseId='db.'+randomBytes(8).toString('hex'),cw=keys('constitution'),aw=keys('archive');
  const cp=signed({registryId,revision:1,previousDigest:constitution.ZERO,archiveDigest:'1'.repeat(64),count:0,consumed:0},constitution,cw);
  const cpDigest=constitution.entryDigest(cp);
  await cpWriter.query(CP_INSERT,[registryId,1,cp.previousDigest,cpDigest,cp.archiveDigest,0,0,JSON.stringify(cp)]);
  const authority=generateKeyPairSync('ed25519'),root={keyId:'audit-key',enabled:true,revoked:false,publicKeyPem:authority.publicKey.export({type:'spki',format:'pem'})};
  let privileges;
  assert.equal((await inspectPrivileges(async q=>{const r=await admin.query(q.text,q.values);privileges=r.rows;return r;})).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const challenge=randomBytes(32).toString('hex');
  assert.equal((await issuer.query(ISSUE,[challenge,databaseId,registryId,1,cpDigest])).rowCount,1);
  const p={databaseId,registryId,revision:1,headDigest:cpDigest,challenge,keyId:root.keyId,rows:privileges};
  const report={...p,signature:sign(null,attestationBytes(p),authority.privateKey).toString('base64')};
  const consumeArgs=[challenge,reportDigest(report),JSON.stringify(report)];
  // CI shares a database. Preserve orphan detection while restricting other valid scopes.
  const scoped=ARCHIVE_SELECT.replace('ORDER BY k.challenge COLLATE "C" LIMIT 10001','WHERE (i.database_id=$1 AND i.registry_id=$2) OR i.challenge IS NULL ORDER BY k.challenge COLLATE "C" LIMIT 10001');
  assert.notEqual(scoped,ARCHIVE_SELECT);
  const readSnapshot=async()=>snapshot((await admin.query(scoped,[databaseId,registryId])).rows);
  const entry=(revision,previousDigest,s)=>signed({databaseId,registryId,revision,previousDigest,archiveDigest:s.digest,count:s.count,consumed:s.consumed,checkpointRevision:1,checkpointHead:cpDigest},archive,aw);
  const first=entry(1,archive.ZERO,await readSnapshot());
  let pinned=first,releaseFlags=[],commitCalls=0,appendCalls=0;
  const adapters={databaseId,registryId,anchorProvider:async()=>({registryId,revision:1,digest:cpDigest}),witnessRootProvider:cw.lookup,authorityRootProvider:async()=>root,archiveAnchorProvider:async()=>({databaseId,registryId,revision:pinned.revision,digest:archive.entryDigest(pinned)}),archiveWitnessRootProvider:aw.lookup};
  const run=(entries,mode='normal',mods={})=>createAtomicArchiveWriter({...adapters,...mods,connect:async()=>({
   async query(sql,args){
    if(sql===ARCHIVE_SELECT)return writer.query(scoped,[databaseId,registryId]);
    if(sql===INSERT)appendCalls++;
    if(sql==='COMMIT'){
     commitCalls++;
     if(mode==='rollback'){await writer.query('ROLLBACK');return {command:'ROLLBACK'};}
     if(mode==='lost-ack'){await writer.query(sql);throw Error('simulated lost acknowledgement after actual commit');}
    }
    return writer.query(sql,args);
   },
   release(discard){releaseFlags.push(discard);}
  })}).append(entries);
  const stored=()=>reader.query(SELECT,[databaseId,registryId]);
  let checkedLock=false;
  const one=await run([first],'normal',{archiveAnchorProvider:async()=>{
   await consumer.query('BEGIN');await consumer.query("SET LOCAL lock_timeout='200ms'");
   try{await assert.rejects(consumer.query(CONSUME,consumeArgs),{code:'55P03'});checkedLock=true;}
   finally{await consumer.query('ROLLBACK');}
   return {databaseId,registryId,revision:1,digest:archive.entryDigest(first)};
  }});
  assert.equal(checkedLock,true);assert.equal(one.status,'ARCHIVE_CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW');
  assert.equal((await stored()).rowCount,1);
  assert.equal((await consumer.query(CONSUME,consumeArgs)).rowCount,1);
  const stale=entry(2,archive.entryDigest(first),{digest:first.archiveDigest,count:first.count,consumed:first.consumed});
  pinned=stale;
  const before=appendCalls;
  assert.equal((await run([first,stale])).status,'ARCHIVE_VERIFICATION_BLOCKED');
  assert.equal(appendCalls,before);
  const second=entry(2,archive.entryDigest(first),await readSnapshot());pinned=second;
  assert.equal(second.consumed,1);
  assert.equal((await run([first,second],'rollback')).status,'APPEND_UNCONFIRMED');
  assert.equal((await stored()).rowCount,1);
  const calls=commitCalls,writes=appendCalls;
  const uncertain=await run([first,second],'lost-ack');
  assert.equal(uncertain.status,'APPEND_UNCONFIRMED');assert.equal(uncertain.mayRetry,false);
  assert.equal(uncertain.authorization,'DENY');assert.equal(uncertain.go13,'HOLD');
  assert.equal(commitCalls,calls+1);assert.equal(appendCalls,writes+1);
  assert.equal(releaseFlags.at(-1),true);
  const history=await stored();assert.equal(history.rowCount,2);assert.equal(history.rows[1].entry_digest,archive.entryDigest(second));
  await assert.rejects(reader.query(LOCK,[registryId,1,cpDigest]),{code:'42501'});
  await writer.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
  await assert.rejects(writer.query(LOCK,[registryId,1,cpDigest]),{code:'25001'});await writer.query('ROLLBACK');
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
