'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const archive=require('../distribution/constitutional-authority-archive-succession-v11.5');
const {intentDigest}=require('../distribution/constitutional-authority-archive-commit-recovery-v12.6');
const {intentBytes,signedIntentDigest}=require('../distribution/constitutional-authority-archive-recovery-receipts-v12.7');
const {snapshot}=require('../distribution/constitutional-authority-archive-recovery-anchor-v13.2');
const succession=require('../distribution/constitutional-authority-archive-recovery-succession-v13.3');
const {INSERT,createSnapshotCustodyWriter}=require('../distribution/constitutional-authority-archive-recovery-snapshot-writer-v13.8');
const {SELECT_HISTORY,SELECT_SNAPSHOT,createSnapshotCustodyReader}=require('../distribution/constitutional-authority-archive-recovery-snapshot-reader-v13.9');
function key(identityId){
 const p=generateKeyPairSync('ed25519');
 return {privateKey:p.privateKey,root:{identityId,keyId:identityId+'-key',enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}};
}
function witnesses(p,protocol,keys){
 return keys.map(k=>{const w={identityId:k.root.identityId,keyId:k.root.keyId};return {...w,signature:sign(null,protocol.witnessBytes(p,w),k.privateKey).toString('base64')};});
}
test('v14.0 live historical snapshot custody persistence, rollback, contention and independent readback',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),a=await connect(),b=await connect(),reader=await connect(),witness=await connect();
  for(const file of ['constitutional-authority-archive-recovery-snapshot-custody-v13.6.sql','constitutional-authority-archive-recovery-snapshot-isolation-v13.7.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  for(const [c,role] of [[a,'writer'],[b,'writer'],[reader,'reader'],[witness,'witness']])await c.query('SET ROLE palaco_snapshot_'+role+'_v137');
  const databaseId='db.'+randomBytes(8).toString('hex'),registryId='palaco.ci.'+randomBytes(8).toString('hex');
  const aw=[key('archive-a'),key('archive-b')],sw=[key('snapshot-a'),key('snapshot-b')],custodian=key('custodian');
  const cp={databaseId,registryId,revision:1,previousDigest:archive.ZERO,archiveDigest:'1'.repeat(64),count:0,consumed:0,checkpointRevision:1,checkpointHead:'2'.repeat(64)};
  cp.witnesses=witnesses(cp,archive,aw);
  const e={checkpoint:cp,attemptId:randomBytes(32).toString('hex'),intentDigest:intentDigest(cp),custodianId:custodian.root.identityId,keyId:custodian.root.keyId};
  e.signature=sign(null,intentBytes(e),custodian.privateKey).toString('base64');
  const d=signedIntentDigest(e);
  const row={signed_intent_digest:d,intent_key:d,attempt_id:e.attemptId,intent_digest:e.intentDigest,database_id:databaseId,registry_id:registryId,revision:'1',envelope:e,intent_recorded_at:'2026-01-01T00:00:00.000000Z',challenge:null,challenge_key:null,challenge_intent:null,observed_revision:null,observed_head_digest:null,challenge_issued_at:null,challenge_expires_at:null,valid_window:null,receipt_key:null,receipt_intent:null,receipt_digest:null,receipts:null,receipt_recorded_at:null,within_window:null};
  const snapshots=[[],[row]];
  const make=(revision,previousDigest,rows)=>{
   const s=snapshot(rows),p={databaseId,registryId,revision,previousDigest,snapshotDigest:s.digest,count:s.count,intents:s.intents,challenges:s.challenges,consumed:s.consumed};
   p.witnesses=witnesses(p,succession,sw);return p;
  };
  const first=make(1,succession.ZERO,snapshots[0]),second=make(2,succession.entryDigest(first),snapshots[1]);
  let pinned=first,source=snapshots[0];
  const anchorProvider=async()=>({databaseId,registryId,revision:pinned.revision,digest:succession.entryDigest(pinned)});
  const common={databaseId,registryId,anchorProvider,rootProvider:async q=>sw.map(k=>k.root).find(r=>r.identityId===q.identityId),custodianRootProvider:async()=>custodian.root,observerRootProvider:async()=>{throw Error('unexpected observer');},historicalRecoveryAuditorProvider:async()=>{throw Error('unexpected receipt');}};
  const query=q=>reader.query(q.text,q.values);
  const writer=c=>createSnapshotCustodyWriter({...common,readQuery:async()=>({rows:source,rowCount:source.length}),appendQuery:q=>c.query(q.text,q.values),historicalSnapshotProvider:async q=>{
   const r=await reader.query(SELECT_SNAPSHOT,[databaseId,registryId,q.revision]);
   assert.equal(r.rowCount,1);assert.equal(r.rows[0].snapshot_digest,q.snapshotDigest);
   const rows=r.rows[0].snapshot_rows;return {rows,rowCount:rows.length};
  }});
  const read=mods=>createSnapshotCustodyReader({...common,readQuery:query,...mods}).inspect();
  const args=(p,rows)=>[databaseId,registryId,p.revision,p.previousDigest,succession.entryDigest(p),p.snapshotDigest,p.count,p.intents,p.challenges,p.consumed,JSON.stringify(p),JSON.stringify(rows)];
  assert.equal((await writer(a).append([first])).status,'SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW');
  assert.equal((await read()).status,'STORED_RECOVERY_SNAPSHOT_INSPECTED_PENDING_HUMAN_REVIEW');
  source=snapshots[1];pinned=second;
  const forged=structuredClone(second);forged.witnesses[0].signature='A'.repeat(86)+'==';pinned=forged;
  assert.equal((await writer(a).append([first,forged])).status,'SNAPSHOT_VERIFICATION_BLOCKED');
  pinned=second;
  await a.query('BEGIN');await a.query(INSERT,args(second,source));
  await b.query('BEGIN');await b.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(b.query(INSERT,args(second,source)),{code:'55P03'});await b.query('ROLLBACK');
  await a.query('ROLLBACK');
  assert.equal((await reader.query(SELECT_HISTORY,[databaseId,registryId])).rowCount,1);
  assert.equal((await read()).status,'STORED_SNAPSHOT_DIVERGENCE');
  const results=await Promise.all([writer(a).append([first,second]),writer(b).append([first,second])]);
  assert.deepEqual(results.map(r=>r.status).sort(),['SNAPSHOT_APPEND_UNCONFIRMED','SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW']);
  const verified=await read();
  assert.equal(verified.status,'STORED_RECOVERY_SNAPSHOT_INSPECTED_PENDING_HUMAN_REVIEW');assert.equal(verified.revision,2);assert.equal(verified.intents,1);
  assert.equal(verified.headDigest,succession.entryDigest(second));assert.equal(verified.authorization,'DENY');assert.equal(verified.go13,'HOLD');
  for(const k of Object.keys(verified).filter(k=>k.startsWith('may')))assert.equal(verified[k],false);
  assert.equal((await read({readQuery:async q=>{const r=await query(q);if(q.text===SELECT_HISTORY)r.rows[0].entry_digest='f'.repeat(64);return r;}})).status,'STORED_SNAPSHOT_DIVERGENCE');
  assert.equal((await read({readQuery:async q=>{const r=await query(q);if(q.text===SELECT_SNAPSHOT&&q.values[2]===2)r.rows[0].snapshot_rows[0].intent_recorded_at='2026-01-01T00:00:00.000001Z';return r;}})).status,'STORED_SNAPSHOT_VERIFICATION_BLOCKED');
  assert.equal((await read({readQuery:async q=>q.text===SELECT_SNAPSHOT?{rows:[],rowCount:0}:query(q)})).status,'STORED_SNAPSHOT_VERIFICATION_BLOCKED');
  await assert.rejects(a.query(SELECT_HISTORY,[databaseId,registryId]),{code:'42501'});
  await assert.rejects(a.query('INSERT INTO palaco_recovery_snapshot_custody.checkpoints SELECT * FROM palaco_recovery_snapshot_custody.checkpoints WHERE false'),{code:'42501'});
  await assert.rejects(reader.query(INSERT,args(second,source)),{code:'42501'});
  await assert.rejects(witness.query(INSERT,args(second,source)),{code:'42501'});
  await assert.rejects(admin.query('DELETE FROM palaco_recovery_snapshot_custody.checkpoints WHERE database_id=$1',[databaseId]),{code:'23514'});
  await assert.rejects(admin.query('UPDATE palaco_recovery_snapshot_custody.checkpoints SET record_count=record_count WHERE database_id=$1',[databaseId]),{code:'23514'});
  await assert.rejects(admin.query('TRUNCATE palaco_recovery_snapshot_custody.checkpoints'),{code:'23514'});
  const ownership=(await admin.query("SELECT r.rolname,r.rolcanlogin,r.rolsuper,p.prosecdef,p.proconfig FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid='palaco_recovery_snapshot_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,jsonb,jsonb)'::regprocedure")).rows[0];
  assert.equal(ownership.rolname,'palaco_snapshot_executor_v137');assert.equal(ownership.rolcanlogin,false);assert.equal(ownership.rolsuper,false);assert.equal(ownership.prosecdef,true);assert.deepEqual(ownership.proconfig,['search_path=pg_catalog, pg_temp']);
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
