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
const base='constitutional-authority-archive-recovery-snapshot-authority-';
const legacy=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-attestation-v23.0');
const next=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-attestation-v23.7');
const gateOld=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-gate-v23.4');
const gateNew=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-gate-v23.9');
const auditOld=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-drift-v22.9');
const auditNew=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-drift-v23.6');
const {INSERT,createConstitutionalPrivilegeEvidenceCustodyWriter}=require('../distribution/'+base+'custody-evidence-history-attestation-privilege-writer-v22.6');
test('v24.0 live protocol cutover, signed historical evidence and atomic continuity',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),writer=await connect(),reader=await connect(),issuer=await connect(),consumer=await connect(),evidenceReader=await connect();
  const migrate=async name=>admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',base+name+'.sql'),'utf8'));
  // v22.8 and v23.1 have already run in this isolated CI database.
  await migrate('custody-evidence-history-attestation-privilege-evidence-v23.2');await migrate('custody-evidence-history-attestation-privilege-isolation-v23.3');
  for(const [c,role] of [[writer,'palaco_privcustody_writer_v225'],[reader,'palaco_privcustody_reader_v225'],[issuer,'palaco_privatt_issuer_v233'],[consumer,'palaco_privatt_consumer_v233'],[evidenceReader,'palaco_privatt_reader_v233']])await c.query('SET ROLE '+role);
  const snapshots=baseline.map(r=>structuredClone(r)),entries=chain(snapshots);
  let index=0;
  const q=c=>r=>c.query(r.text,r.values);
  const common={databaseId,registryId,readQuery:q(reader),anchorProvider:async()=>({databaseId,registryId,revision:index+1,digest:succession.entryDigest(entries[index])}),rootProvider:async x=>[a,b].find(k=>k.root.identityId===x.identityId)?.root,historicalCheckpointProvider:async x=>({...x,signal:undefined,status:'HISTORICAL_CHECKPOINT_VERIFIED_PENDING_HUMAN_REVIEW'}),historicalAuthorityRootProvider:async()=>authority.root,protocolPolicyProvider:async x=>({...x,signal:undefined,historicalAllowed:true})};
  const append=createConstitutionalPrivilegeEvidenceCustodyWriter({...common,readQuery:async()=>({rows:snapshots[index],rowCount:snapshots[index].length}),custodyReadQuery:q(reader),appendQuery:q(writer)});
  assert.equal((await append.append(entries.slice(0,1))).status,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_RECORDED_PENDING_HUMAN_REVIEW');
  const adapters={...common,authorityRootProvider:async()=>authority.root,challengeReadQuery:q(evidenceReader),issueQuery:q(issuer),consumeQuery:q(consumer)};
  const oldGate=gateOld.createConstitutionalPrivilegeEvidenceGate(adapters);
  const legacyRows=(await admin.query(auditOld.SELECT,['palaco_privcustody_writer_v225',['palaco_privcustody_writer_v225','palaco_privcustody_reader_v225','palaco_privcustody_witness_v225','palaco_privcustody_executor_v225'],'palaco_privilege_evidence_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb)'])).rows;
  assert.equal(auditOld.assess(legacyRows).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const signed=(issued,rows,verifier)=>{const {protocol,challenge,revision,headDigest}=issued;const report={protocol,databaseId,registryId,revision,headDigest,challenge,keyId:authority.root.keyId,rows};const bytes=verifier.attestationBytes(report);assert.ok(bytes);report.signature=sign(null,bytes,authority.pair.privateKey).toString('base64');return report;};
  const oldIssued=await oldGate.issue(),pending=await oldGate.issue();assert.equal(oldIssued.status,'CHALLENGE_ISSUED');assert.equal(pending.status,'CHALLENGE_ISSUED');
  const oldReport=signed(oldIssued,legacyRows,legacy),pendingReport=signed(pending,legacyRows,legacy);
  const recorded='CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW';
  assert.equal((await oldGate.consume({challenge:oldIssued.challenge,report:oldReport})).status,recorded);
  const evidence='palaco_privcustody_attestation.evidence';
  const stored=(await evidenceReader.query('SELECT * FROM '+evidence+' WHERE challenge=$1',[oldIssued.challenge])).rows[0];
  await migrate('custody-evidence-history-attestation-privilege-atomic-v23.5');await migrate('custody-evidence-history-attestation-privilege-protocol-v23.8');
  const historical=(await evidenceReader.query('SELECT * FROM '+evidence+' WHERE challenge=$1',[oldIssued.challenge])).rows[0];
  assert.deepEqual(historical,{...stored,protocol:'23.0'});
  assert.equal(gateOld.reportDigest(historical.report),historical.report_digest);
  assert.equal(legacy.verifyAttestation({...oldIssued,report:historical.report,root:authority.root}).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  assert.equal((await consumer.query(gateNew.CONSUME,[pending.challenge,gateOld.reportDigest(pendingReport),JSON.stringify(pendingReport)])).rowCount,0);
  let modernRows;const audit=await auditNew.inspectPrivileges(async r=>{const x=await q(admin)(r);modernRows=x.rows;return x;});assert.equal(audit.status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW',JSON.stringify(audit));
  const gateway=gateNew.createConstitutionalPrivilegeEvidenceGate(adapters);
  const issued=await gateway.issue();assert.equal(issued.status,'CHALLENGE_ISSUED');assert.equal(issued.protocol,'23.7');
  const report=signed(issued,modernRows,next);
  assert.equal((await gateway.consume({challenge:issued.challenge,report:{...report,protocol:'23.0'}})).status,'ATTESTATION_BLOCKED');
  const saved=await gateway.consume({challenge:issued.challenge,report});assert.equal(saved.status,recorded);assert.equal(saved.reportDigest,gateNew.reportDigest(report));
  assert.equal((await gateway.consume({challenge:issued.challenge,report})).status,'CHALLENGE_BLOCKED');
  for(const x of [saved,issued]){assert.equal(x.authorization,'DENY');assert.equal(x.go13,'HOLD');}
  const contested=await gateway.issue();assert.equal(contested.status,'CHALLENGE_ISSUED');
  const contestedReport=signed(contested,modernRows,next);
  const consumer2=await connect();await consumer2.query('SET ROLE palaco_privatt_consumer_v233');
  const args=[contested.challenge,gateNew.reportDigest(contestedReport),JSON.stringify(contestedReport)];
  const race=await Promise.all([consumer.query(gateNew.CONSUME,args),consumer2.query(gateNew.CONSUME,args)]);
  assert.deepEqual(race.map(r=>r.rowCount).sort(),[0,1]);
  for(const sql of ['GRANT SELECT(snapshot_rows) ON palaco_privilege_evidence_custody.checkpoints TO palaco_privatt_executor_v233','REVOKE SELECT(entry_digest) ON palaco_privilege_evidence_custody.checkpoints FROM palaco_privatt_executor_v233']){
   await admin.query('BEGIN');
   try {
    await admin.query(sql);
    let driftRows;const drift=await auditNew.inspectPrivileges(async r=>{const x=await q(admin)(r);driftRows=x.rows;return x;});
    assert.equal(drift.status,'PRIVILEGE_DRIFT',sql);
    assert.ok(drift.findings.some(x=>x.endsWith(':readable_columns')));
    assert.equal(next.verifyAttestation({...issued,report:signed(issued,driftRows,next),root:authority.root}).status,'ATTESTATION_BLOCKED');
   } finally {await admin.query('ROLLBACK');}
   assert.equal((await auditNew.inspectPrivileges(q(admin))).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  }
  const stale=await gateway.issue();assert.equal(stale.status,'CHALLENGE_ISSUED');const staleReport=signed(stale,modernRows,next);
  // An uncommitted successor holds the same archive-scope lock as issue/consume.
  index=1;const p=entries[1];
  await writer.query('BEGIN');
  await writer.query(INSERT,[databaseId,registryId,p.revision,p.previousDigest,succession.entryDigest(p),p.snapshotDigest,p.count,p.pending,p.consumed,p.legacyCount,p.currentCount,JSON.stringify(p),JSON.stringify(snapshots[1])]);
  await consumer.query('BEGIN');await consumer.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(consumer.query(gateNew.CONSUME,[stale.challenge,gateNew.reportDigest(staleReport),JSON.stringify(staleReport)]),{code:'55P03'});await consumer.query('ROLLBACK');
  await writer.query('COMMIT');
  assert.equal((await consumer.query(gateNew.CONSUME,[stale.challenge,gateNew.reportDigest(staleReport),JSON.stringify(staleReport)])).rowCount,0);
  assert.equal((await issuer.query(gateNew.ISSUE,[randomBytes(32).toString('hex'),databaseId,registryId,1,stale.headDigest])).rowCount,0);
  await assert.rejects(issuer.query('SELECT * FROM '+evidence),{code:'42501'});
  await assert.rejects(consumer.query('SELECT * FROM '+evidence),{code:'42501'});
  await assert.rejects(evidenceReader.query(gateNew.ISSUE,[randomBytes(32).toString('hex'),databaseId,registryId,2,succession.entryDigest(p)]),{code:'42501'});
  await admin.query('SET ROLE palaco_privatt_executor_v233');
  try{await admin.query('SELECT database_id,registry_id,revision,entry_digest FROM palaco_privilege_evidence_custody.checkpoints LIMIT 1');await assert.rejects(admin.query('SELECT snapshot_rows FROM palaco_privilege_evidence_custody.checkpoints'),{code:'42501'});}finally{await admin.query('RESET ROLE');}
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
