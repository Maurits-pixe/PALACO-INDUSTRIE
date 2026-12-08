'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const constitution=require('../distribution/attestation-checkpoint-succession-v9.7');
const archive=require('../distribution/constitutional-authority-archive-succession-v11.5');
const {INSERT:CONSTITUTION_INSERT}=require('../distribution/attestation-checkpoint-writer-v10.2');
const {SELECT:ARCHIVE_SELECT}=require('../distribution/constitutional-authority-archive-continuity-v11.3');
const {snapshot}=require('../distribution/constitutional-authority-archive-anchor-v11.4');
const {INSERT,createArchiveWriter}=require('../distribution/constitutional-authority-archive-writer-v12.0');
const {SELECT,createArchiveReader}=require('../distribution/constitutional-authority-archive-reader-v12.1');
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
test('v12.2 live signed archive persistence, isolated roles and competing writers',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),a=await connect(),b=await connect(),reader=await connect(),witness=await connect(),cr=await connect(),ar=await connect();
  // v11.1 provisions the earlier authority schema in the same CI database.
  // Standalone runs may provision the prerequisites in an otherwise fresh database.
  await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql/attestation-checkpoint-succession-v10.0.sql'),'utf8'));
  await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql/attestation-succession-authority-v10.1.sql'),'utf8'));
  const existing=(await admin.query("SELECT to_regclass('palaco_constitutional_authority.issued') AS t")).rows[0].t;
  if(!existing)for(const file of ['constitutional-authority-evidence-v10.7.sql','constitutional-authority-isolation-v10.8.sql','constitutional-authority-atomic-continuity-v11.0.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  for(const file of ['constitutional-authority-archive-succession-v11.8.sql','constitutional-authority-archive-isolation-v11.9.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  for(const [c,role] of [[a,'palaco_archive_writer_v119'],[b,'palaco_archive_writer_v119'],[reader,'palaco_archive_reader_v119'],[witness,'palaco_archive_witness_v119'],[cr,'palaco_attestation_reader_v101'],[ar,'palaco_constauth_reader_v108']])await c.query('SET ROLE '+role);
  const registryId='palaco.ci.'+randomBytes(8).toString('hex'),databaseId='db.'+randomBytes(8).toString('hex'),cw=keys('constitution'),aw=keys('archive');
  const cp=signed({registryId,revision:1,previousDigest:constitution.ZERO,archiveDigest:'1'.repeat(64),count:0,consumed:0},constitution,cw);
  const cpDigest=constitution.entryDigest(cp);
  await admin.query(CONSTITUTION_INSERT,[registryId,1,cp.previousDigest,cpDigest,cp.archiveDigest,0,0,JSON.stringify(cp)]);
  // Scope the actual archive read to this test's isolated identity, because CI shares a database.
  const scoped=ARCHIVE_SELECT.replace('ORDER BY k.challenge COLLATE "C" LIMIT 10001','WHERE i.database_id=$1 AND i.registry_id=$2 ORDER BY k.challenge COLLATE "C" LIMIT 10001');
  assert.notEqual(scoped,ARCHIVE_SELECT);
  const archiveQuery=async()=>ar.query(scoped,[databaseId,registryId]);
  const s=snapshot((await archiveQuery()).rows);
  const make=(revision,previousDigest)=>signed({databaseId,registryId,revision,previousDigest,archiveDigest:s.digest,count:s.count,consumed:s.consumed,checkpointRevision:1,checkpointHead:cpDigest},archive,aw);
  const first=make(1,archive.ZERO),second=make(2,archive.entryDigest(first));
  let pinned=first;
  const adapters={databaseId,registryId,archiveQuery,checkpointQuery:q=>cr.query(q.text,q.values),anchorProvider:async()=>({registryId,revision:1,digest:cpDigest}),witnessRootProvider:cw.lookup,authorityRootProvider:async()=>{throw Error('unexpected consumed evidence');},archiveAnchorProvider:async()=>({databaseId,registryId,revision:pinned.revision,digest:archive.entryDigest(pinned)}),archiveWitnessRootProvider:aw.lookup};
  const writer=c=>createArchiveWriter({...adapters,appendQuery:q=>c.query(q.text,q.values)});
  const read=mods=>createArchiveReader({...adapters,readQuery:q=>reader.query(q.text,q.values),...mods}).inspect();
  const args=p=>[databaseId,registryId,p.revision,p.previousDigest,archive.entryDigest(p),p.archiveDigest,p.checkpointRevision,p.checkpointHead,p.count,p.consumed,JSON.stringify(p)];
  const recorded=await writer(a).append([first]);
  assert.equal(recorded.status,'ARCHIVE_CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW');
  assert.equal(recorded.authorization,'DENY');assert.equal(recorded.go13,'HOLD');
  assert.equal((await read()).status,'STORED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');
  const forged=structuredClone(second);forged.witnesses[0].signature='A'.repeat(86)+'==';pinned=forged;
  assert.equal((await writer(a).append([first,forged])).status,'ARCHIVE_VERIFICATION_BLOCKED');
  pinned=second;
  await a.query('BEGIN');await a.query(INSERT,args(second));
  await b.query('BEGIN');await b.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(b.query(INSERT,args(second)),{code:'55P03'});await b.query('ROLLBACK');
  await a.query('ROLLBACK');
  assert.equal((await reader.query(SELECT,[databaseId,registryId])).rowCount,1);
  const results=await Promise.all([writer(a).append([first,second]),writer(b).append([first,second])]);
  assert.deepEqual(results.map(r=>r.status).sort(),['APPEND_UNCONFIRMED','ARCHIVE_CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW']);
  const verified=await read();assert.equal(verified.status,'STORED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');assert.equal(verified.revision,2);
  assert.equal(verified.headDigest,archive.entryDigest(second));
  for(const k of Object.keys(verified).filter(k=>k.startsWith('may')))assert.equal(verified[k],false);
  assert.equal((await read({readQuery:async q=>{const r=await reader.query(q.text,q.values);r.rows[0].archive_digest='0'.repeat(64);return r;}})).status,'STORED_ARCHIVE_DIVERGENCE');
  assert.equal((await read({readQuery:async q=>{const r=await reader.query(q.text,q.values);return {rows:r.rows.slice(0,1),rowCount:1};}})).status,'STORED_ARCHIVE_VERIFICATION_BLOCKED');
  await assert.rejects(a.query(SELECT,[databaseId,registryId]),{code:'42501'});
  await assert.rejects(a.query('INSERT INTO palaco_constauth_archive.checkpoints SELECT * FROM palaco_constauth_archive.checkpoints WHERE false'),{code:'42501'});
  await assert.rejects(reader.query(INSERT,args(second)),{code:'42501'});
  await assert.rejects(witness.query(INSERT,args(second)),{code:'42501'});
  await assert.rejects(admin.query('DELETE FROM palaco_constauth_archive.checkpoints WHERE database_id=$1',[databaseId]),{code:'23514'});
  const ownership=(await admin.query("SELECT r.rolname,r.rolcanlogin,r.rolsuper,p.prosecdef,p.proconfig FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid='palaco_constauth_archive.append_checkpoint(text,text,bigint,text,text,text,bigint,text,integer,integer,jsonb)'::regprocedure")).rows[0];
  assert.equal(ownership.rolname,'palaco_archive_executor_v119');assert.equal(ownership.rolcanlogin,false);assert.equal(ownership.rolsuper,false);assert.equal(ownership.prosecdef,true);assert.deepEqual(ownership.proconfig,['search_path=pg_catalog, pg_temp']);
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
