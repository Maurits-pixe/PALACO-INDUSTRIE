'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {snapshot}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-anchor-v22.0');
const succession=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-succession-v22.1');
const {createIntegratedConstitutionalPrivilegeEvidenceAuditor}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-integrated-v22.2');
const old=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v20.8');
const modern=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v21.5');
const legacyGate=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.2');
const currentGate=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-gate-v21.7');
const databaseId='db.archive',registryId='palaco.archive',headDigest='f'.repeat(64);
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
function fixture(snapshots=baseline,overrides={}){
 const copies=snapshots.map(rows=>structuredClone(rows)),entries=chain(copies),anchor={databaseId,registryId,revision:entries.length,digest:succession.entryDigest(entries.at(-1))};
 const query=rows=>({rows:structuredClone(rows),rowCount:rows.length});
 const adapters={databaseId,registryId,anchorProvider:async()=>anchor,historyProvider:async()=>entries,readQuery:async()=>query(copies.at(-1)),historicalSnapshotProvider:async q=>query(copies[q.revision-1]),rootProvider:async q=>[a,b].find(k=>k.root.identityId===q.identityId)?.root,historicalCheckpointProvider:async q=>({...q,signal:undefined,status:'HISTORICAL_CHECKPOINT_VERIFIED_PENDING_HUMAN_REVIEW'}),historicalAuthorityRootProvider:async()=>authority.root,protocolPolicyProvider:async q=>({...q,signal:undefined,historicalAllowed:true}),...overrides};
 return {entries,anchor,adapters,inspect:()=>createIntegratedConstitutionalPrivilegeEvidenceAuditor(adapters).inspect()};
}
async function status(snapshots,expected,overrides){const r=await fixture(snapshots,overrides).inspect();assert.equal(r.status,expected);assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);return r;}
test('v22.3 legitimate multi-protocol history and pending-to-consumed transition',async()=>{const r=await status(baseline,'INTEGRATED_CONSTITUTIONAL_PRIVILEGE_EVIDENCE_INSPECTED_PENDING_HUMAN_REVIEW');assert.equal(r.revision,3);assert.equal(r.count,3);assert.equal(r.pending,1);assert.equal(r.consumed,2);assert.equal(r.legacyCount,1);assert.equal(r.currentCount,1);});
test('v22.3 valid dual-signed replacement of an existing challenge with unchanged totals',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[2][1]=row('2','20.8');s[2][1].issued_at='2026-01-01T00:00:00.000001Z';await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE');});
test('v22.3 valid dual-signed rewrite of consumed evidence timestamp',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[2][0].recorded_at='2026-01-01T00:01:00.000001Z';assert.equal(s[0][0].recorded_at,'2026-01-01T00:01:00.000000Z');assert.equal(s[1][0].recorded_at,'2026-01-01T00:01:00.000000Z');await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE');});
test('v22.3 valid dual-signed deletion and replacement with equal counts',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[2]=[s[2][0],s[2][2],row('4','21.5')];await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE');});
test('v22.3 newly introduced legacy challenge after modern protocol observed',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[2].push(row('4','20.8'));await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_PROTOCOL_HISTORY_DIVERGENCE');});
test('v22.3 late consumption of legacy challenge after modern protocol observed',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[2][1]=row('2','20.8',true);await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_PROTOCOL_HISTORY_DIVERGENCE');});
test('v22.3 omitted live record against independently pinned snapshot',async()=>{await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_DIVERGENCE',{readQuery:async()=>({rows:baseline[2].slice(0,2),rowCount:2})});});
test('v22.3 missing historical snapshot fails closed',async()=>{await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SNAPSHOT_DIVERGENCE',{historicalSnapshotProvider:async()=>({rows:[],rowCount:0})});});
test('v22.3 rollback against external anchor',async()=>{const f=fixture();f.adapters.historyProvider=async()=>f.entries.slice(0,2);assert.equal((await f.inspect()).status,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED');});
test('v22.3 alternate signed fork against external head',async()=>{const f=fixture(),s=baseline.map(rows=>structuredClone(rows));s[2][0].recorded_at='2026-01-01T00:01:00.000001Z';f.adapters.historyProvider=async()=>chain(s);assert.equal((await f.inspect()).status,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED');});
test('v22.3 revoked or substituted witness key',async()=>{for(const root of [{...a.root,revoked:true},{...a.root,publicKeyPem:replacement.root.publicKeyPem}])await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED',{rootProvider:async q=>q.identityId===a.root.identityId?root:b.root});});
test('v22.3 historical policy denial and revoked authority key',async()=>{await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{protocolPolicyProvider:async q=>({...q,signal:undefined,historicalAllowed:false})});await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{historicalAuthorityRootProvider:async()=>({...authority.root,revoked:true})});});
test('v22.3 forged evidence in a freshly signed archive',async()=>{const s=baseline.map(rows=>structuredClone(rows));s[0][0].report.signature='A'.repeat(86)+'==';await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED');});

test('v22.3 extra unsigned checkpoint or witness fields cannot enter history',async()=>{
 for(const mutate of [p=>p.extra=true,p=>p.witnesses[0].extra=true]){
  const f=fixture();mutate(f.entries[0]);assert.equal((await f.inspect()).status,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_SUCCESSION_BLOCKED');
 }
});
test('v22.3 independently signed snapshot with expanded executor column rights is blocked',async()=>{
 const s=baseline.map(rows=>structuredClone(rows)),r=s[2][2];
 r.report.rows[4].readable_columns.push('snapshot_rows');
 r.report.signature=sign(null,modern.attestationBytes(r.report),authority.pair.privateKey).toString('base64');
 r.report_digest=currentGate.reportDigest(r.report);
 await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED');
});

test('v22.3 consumed record cannot revert to pending even if another record is consumed to preserve totals',async()=>{
 const s=baseline.map(rows=>structuredClone(rows));
 s[2][0]=row('1','20.8');s[2][1]=row('2','20.8',true);
 await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_RECORD_DIVERGENCE');
});
test('v22.3 independent checkpoint provider cannot substitute historical digest',async()=>{
 await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{historicalCheckpointProvider:async q=>({...q,signal:undefined,headDigest:'0'.repeat(64),status:'HISTORICAL_CHECKPOINT_VERIFIED_PENDING_HUMAN_REVIEW'})});
});

test('v22.3 independently signed history with missing mandatory executor column is blocked',async()=>{
 const s=baseline.map(rows=>structuredClone(rows)),r=s[2][2];
 r.report.rows[4].readable_columns=r.report.rows[4].readable_columns.filter(c=>c!=='entry_digest');
 r.report.signature=sign(null,modern.attestationBytes(r.report),authority.pair.privateKey).toString('base64');
 r.report_digest=currentGate.reportDigest(r.report);
 await status(s,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED');
});
test('v22.3 historical protocol policy cannot substitute challenge identity',async()=>{
 await status(baseline,'CONSTITUTIONAL_PRIVILEGE_EVIDENCE_FORENSIC_BLOCKED',{protocolPolicyProvider:async q=>({...q,signal:undefined,challenge:'0'.repeat(64),historicalAllowed:true})});
});
