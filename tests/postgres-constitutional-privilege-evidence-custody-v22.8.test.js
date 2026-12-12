'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {snapshot}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-anchor-v22.0');
const succession=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-succession-v22.1');
const {createIntegratedConstitutionalPrivilegeEvidenceAuditor}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-integrated-v22.2');
const old=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v20.8');
const modern=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v21.5');
const legacyGate=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.2');
const currentGate=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.7');
const databaseId='db.histevidence.'+randomBytes(8).toString('hex'),registryId='palaco.histevidence.'+randomBytes(8).toString('hex'),headDigest='f'.repeat(64);
function key(identityId){const pair=generateKeyPairSync('ed25519');return {pair,root:{identityId,keyId:identityId+'-key',enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})}};}
const a=key('witness-a'),b=key('witness-b'),authority=key('authority'),replacement=key('replacement');
const roles=['palaco_histevidence_writer_v203','palaco_histevidence_reader_v203','palaco_histevidence_witness_v203','palaco_histevidence_executor_v203','palaco_histevatt_executor_v211'];
function roleRows(protocol){return roles.slice(0,protocol==='20.8'?4:5).map((rolname,i)=>({
 rolname,elevated:false,membership:false,usage:i!==2,create_schema:false,read_table:i===1||i===3,insert_table:i===3,extra_table:false,read_column:i===1||i===3||i===4,insert_column:i===3,execute_fn:i===0||i===3,owner:roles[3],definer:true,durable_table:true,guard_shape:true,unexpected_execute:false,unexpected_table_acl:false,unexpected_column_acl:false,unexpected_schema_acl:false,config:['search_path=pg_catalog, pg_temp'],
 ...(protocol==='21.5'?{readable_columns:i===4?['database_id','entry_digest','registry_id','revision']:i===1||i===3?['database_id','registry_id','revision','previous_digest','entry_digest','snapshot_digest','record_count','pending_count','consumed_count','legacy_count','current_count','evidence','snapshot_rows','recorded_at'].sort():[]}:{} )
}));}
function row(c,protocol,consumed=false){
 const challenge=c.repeat(64),r={challenge,database_id:databaseId,registry_id:registryId,revision:'1',head_digest:headDigest,protocol,issued_at:'2026-01-01T00:00:00.000000Z',expires_at:'2026-01-01T00:10:00.000000Z',evidence_challenge:null,evidence_protocol:null,report_digest:null,report:null,recorded_at:null,valid_window:true,within_window:null};
 if(consumed){
  const report={databaseId,registryId,revision:1,headDigest,challenge,keyId:authority.root.keyId,rows:roleRows(protocol),protocol};
  report.signature=sign(null,(protocol==='20.8'?old:modern).attestationBytes(report),authority.pair.privateKey).toString('base64');
  Object.assign(r,{evidence_challenge:challenge,evidence_protocol:protocol,report_digest:(protocol==='20.8'?legacyGate:currentGate).reportDigest(report),report,recorded_at:'2026-01-01T00:01:00.000000Z',within_window:true});
 }
 return r;
}
const oldDone=row('1','20.8',true),oldPending=row('2','20.8'),newPending=row('3','21.5'),newDone=row('3','21.5',true);
const baseline=[[oldDone,oldPending],[oldDone,oldPending,newPending],[oldDone,oldPending,newDone]];
function chain(snapshots){
 let previousDigest=succession.ZERO;
 return snapshots.map((rows,i)=>{
  const {digest:snapshotDigest,...counts}=snapshot(rows,databaseId,registryId);
  const p={databaseId,registryId,revision:i+1,previousDigest,snapshotDigest,...counts};
  p.witnesses=[a,b].map(k=>{const w={identityId:k.root.identityId,keyId:k.root.keyId};return {...w,signature:sign(null,succession.witnessBytes(p,w),k.pair.privateKey).toString('base64')};});
  previousDigest=succession.entryDigest(p);return p;
 });
}
const fs=require('node:fs'),path=require('node:path');
const {INSERT,createConstitutionalPrivilegeEvidenceCustodyWriter}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-writer-v22.6');
const {SELECT_HISTORY,SELECT_SNAPSHOT,createConstitutionalPrivilegeEvidenceCustodyReader}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-reader-v22.7');
test('v22.8 PostgreSQL constitutional privilege evidence custody, contention, rollback and independent readback',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),writerA=await connect(),writerB=await connect(),reader=await connect(),witness=await connect();
  for(const file of ['custody-evidence-history-attestation-privilege-custody-v22.4','custody-evidence-history-attestation-privilege-isolation-v22.5'])await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql','constitutional-authority-archive-recovery-snapshot-authority-'+file+'.sql'),'utf8'));
  for(const [c,role] of [[writerA,'writer'],[writerB,'writer'],[reader,'reader'],[witness,'witness']])await c.query('SET ROLE palaco_privcustody_'+role+'_v225');
  const snapshots=baseline.map(rows=>structuredClone(rows)),entries=chain(snapshots);
  let index=0;
  const query=q=>reader.query(q.text,q.values);
  const common={databaseId,registryId,anchorProvider:async()=>({databaseId,registryId,revision:index+1,digest:succession.entryDigest(entries[index])}),rootProvider:async q=>[a,b].find(k=>k.root.identityId===q.identityId)?.root,historicalCheckpointProvider:async q=>({...q,signal:undefined,status:'HISTORICAL_CHECKPOINT_VERIFIED_PENDING_HUMAN_REVIEW'}),historicalAuthorityRootProvider:async()=>authority.root,protocolPolicyProvider:async q=>({...q,signal:undefined,historicalAllowed:true})};
  const writer=(c,mods={})=>createConstitutionalPrivilegeEvidenceCustodyWriter({...common,readQuery:async()=>({rows:structuredClone(snapshots[index]),rowCount:snapshots[index].length}),custodyReadQuery:query,appendQuery:q=>c.query(q.text,q.values),...mods});
  const read=(mods={})=>createConstitutionalPrivilegeEvidenceCustodyReader({...common,readQuery:query,...mods}).inspect();
  const args=(p,rows)=>[databaseId,registryId,p.revision,p.previousDigest,succession.entryDigest(p),p.snapshotDigest,p.count,p.pending,p.consumed,p.legacyCount,p.currentCount,JSON.stringify(p),JSON.stringify(rows)];
  const recorded='CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW',unconfirmed='CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_APPEND_UNCONFIRMED',verified='STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW';
  assert.equal((await writer(writerA).append(entries.slice(0,1))).status,recorded);
  assert.equal((await read()).status,verified);
  index=1;
  let writes=0;
  const forged=structuredClone(entries.slice(0,2));forged[1].witnesses[0].signature='A'.repeat(86)+'==';
  assert.equal((await writer(writerA,{appendQuery:async()=>{writes++;throw Error('must not write');}}).append(forged)).status,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_VERIFICATION_BLOCKED');assert.equal(writes,0);
  await writerA.query('BEGIN');await writerA.query(INSERT,args(entries[1],snapshots[1]));
  await writerB.query('BEGIN');await writerB.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(writerB.query(INSERT,args(entries[1],snapshots[1])),{code:'55P03'});await writerB.query('ROLLBACK');
  await writerA.query('ROLLBACK');
  assert.equal((await reader.query(SELECT_HISTORY,[databaseId,registryId])).rowCount,1);
  assert.equal((await read()).status,'STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE');
  const outcomes=await Promise.all([writer(writerA).append(entries.slice(0,2)),writer(writerB).append(entries.slice(0,2))]);
  assert.deepEqual(outcomes.map(x=>x.status).sort(),[recorded,unconfirmed].sort());
  assert.equal(outcomes.find(x=>x.status===unconfirmed).entryDigest,succession.entryDigest(entries[1]));
  assert.equal((await read()).status,verified);
  index=2;
  const saved=await writer(writerA).append(entries);assert.equal(saved.status,recorded);
  const audit=await read();assert.equal(audit.status,verified);assert.equal(audit.revision,3);assert.equal(audit.count,3);assert.equal(audit.pending,1);assert.equal(audit.consumed,2);assert.equal(audit.legacyCount,1);assert.equal(audit.currentCount,1);assert.equal(audit.headDigest,succession.entryDigest(entries[2]));
  for(const x of [saved,audit,...outcomes]){assert.equal(x.authorization,'DENY');assert.equal(x.go13,'HOLD');for(const k of Object.keys(x).filter(k=>k.startsWith('may')))assert.equal(x[k],false);}
  assert.equal((await read({readQuery:async q=>{const r=await query(q);if(q.text===SELECT_HISTORY)r.rows[0].entry_digest='0'.repeat(64);return r;}})).status,'STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_DIVERGENCE');
  assert.equal((await read({readQuery:async q=>{const r=await query(q);if(q.text===SELECT_SNAPSHOT&&q.values[2]===2)r.rows[0].snapshot_rows[0].recorded_at='2026-01-01T00:01:00.000001Z';return r;}})).status,'STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_VERIFICATION_BLOCKED');
  assert.equal((await read({readQuery:async q=>q.text===SELECT_SNAPSHOT?{rows:[],rowCount:0}:query(q)})).status,'STORED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_VERIFICATION_BLOCKED');
  await assert.rejects(writerA.query(SELECT_HISTORY,[databaseId,registryId]),{code:'42501'});
  await assert.rejects(writerA.query('INSERT INTO palaco_privilege_evidence_custody.checkpoints SELECT * FROM palaco_privilege_evidence_custody.checkpoints WHERE false'),{code:'42501'});
  await assert.rejects(reader.query(INSERT,args(entries[2],snapshots[2])),{code:'42501'});
  await assert.rejects(witness.query(SELECT_HISTORY,[databaseId,registryId]),{code:'42501'});
  await assert.rejects(witness.query(INSERT,args(entries[2],snapshots[2])),{code:'42501'});
  for(const sql of ['UPDATE palaco_privilege_evidence_custody.checkpoints SET record_count=record_count','DELETE FROM palaco_privilege_evidence_custody.checkpoints','TRUNCATE palaco_privilege_evidence_custody.checkpoints'])await assert.rejects(admin.query(sql),{code:'23514'});
  const ownership=(await admin.query("SELECT r.rolname,r.rolcanlogin,r.rolsuper,p.prosecdef,p.proconfig FROM pg_proc p JOIN pg_roles r ON r.oid=p.proowner WHERE p.oid='palaco_privilege_evidence_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb)'::regprocedure")).rows[0];
  assert.equal(ownership.rolname,'palaco_privcustody_executor_v225');assert.equal(ownership.rolcanlogin,false);assert.equal(ownership.rolsuper,false);assert.equal(ownership.prosecdef,true);assert.deepEqual(ownership.proconfig,['search_path=pg_catalog, pg_temp']);
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
