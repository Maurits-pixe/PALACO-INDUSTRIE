'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const constitutional=require('../distribution/attestation-checkpoint-succession-v9.7');
const archive=require('../distribution/constitutional-authority-archive-succession-v11.5');
const {snapshot}=require('../distribution/constitutional-authority-archive-anchor-v11.4');
const {createIntegratedAuthorityArchiveAuditor}=require('../distribution/constitutional-authority-archive-integrated-v11.6');
const {attestationBytes}=require('../distribution/attestation-succession-authority-attestation-v10.6');
const {reportDigest}=require('../distribution/constitutional-authority-gate-v10.9');
const registryId='palaco.constitution',databaseId='db.test';
function witnesses(prefix){
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:prefix+'-'+i,keyId:prefix+'-key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 return {roots,pairs,lookup:async({identityId})=>roots.find(r=>r.identityId===identityId)};
}
function signed(p,protocol,w){
 return {...p,witnesses:w.roots.map((r,i)=>{
  const x={identityId:r.identityId,keyId:r.keyId};
  return {...x,signature:sign(null,protocol.witnessBytes(p,x),w.pairs[i].privateKey).toString('base64')};
 })};
}
function fixture(){
 const cw=witnesses('constitution'),aw=witnesses('archive');
 const first=signed({registryId,revision:1,previousDigest:constitutional.ZERO,archiveDigest:'1'.repeat(64),count:1,consumed:0},constitutional,cw);
 const second=signed({registryId,revision:2,previousDigest:constitutional.entryDigest(first),archiveDigest:'2'.repeat(64),count:2,consumed:0},constitutional,cw);
 const chain=[first,second].map(p=>({registry_id:registryId,revision:String(p.revision),previous_digest:p.previousDigest,entry_digest:constitutional.entryDigest(p),archive_digest:p.archiveDigest,record_count:p.count,consumed_count:p.consumed,evidence:p}));
 const authority=generateKeyPairSync('ed25519');
 const root={keyId:'authority-key',enabled:true,revoked:false,publicKeyPem:authority.publicKey.export({type:'spki',format:'pem'})};
 const roles=['palaco_attestation_writer_v101','palaco_attestation_reader_v101','palaco_attestation_witness_v101','palaco_attestation_executor_v101'];
 const privileges=roles.map((rolname,i)=>({rolname,elevated:false,membership:false,usage:i!==2,create_schema:false,read_table:i===1||i===3,insert_table:i===3,extra_table:false,read_column:i===1||i===3,insert_column:i===3,execute_fn:i===0||i===3,owner:roles[3],definer:true,unexpected_execute:false,config:['search_path=pg_catalog, pg_temp']}));
 const pending={challenge:'a'.repeat(64),issued_challenge:'a'.repeat(64),database_id:databaseId,registry_id:registryId,revision:'1',head_digest:chain[0].entry_digest,issued_at:'2026-01-01T00:00:00.000000Z',expires_at:'2026-01-01T00:10:00.000000Z',evidence_challenge:null,report_digest:null,report:null,recorded_at:null,valid_window:true,within_window:null};
 const challenge='b'.repeat(64);
 const p={databaseId,registryId,revision:2,headDigest:chain[1].entry_digest,challenge,keyId:root.keyId,rows:privileges};
 const report={...p,signature:sign(null,attestationBytes(p),authority.privateKey).toString('base64')};
 const rows=[pending,{...pending,challenge,issued_challenge:challenge,revision:'2',head_digest:chain[1].entry_digest,evidence_challenge:challenge,report_digest:reportDigest(report),report,recorded_at:'2026-01-01T00:01:00.000000Z',within_window:true}];
 function entry(revision,previousDigest,records,checkpointRevision,checkpointHead=chain[checkpointRevision-1].entry_digest){
  const s=snapshot(records);
  return signed({databaseId,registryId,revision,previousDigest,archiveDigest:s.digest,count:s.count,consumed:s.consumed,checkpointRevision,checkpointHead},archive,aw);
 }
 const genesis=entry(1,archive.ZERO,[pending],1),head=entry(2,archive.entryDigest(genesis),rows,2),entries=[genesis,head];
 const anchor={databaseId,registryId,revision:2,digest:archive.entryDigest(head)};
 let reads=0,checkpointReads=0;
 const adapters={databaseId,registryId,archiveQuery:async()=>{reads++;return {rows,rowCount:rows.length};},checkpointQuery:async()=>{checkpointReads++;return {rows:chain,rowCount:chain.length};},anchorProvider:async()=>({registryId,revision:2,digest:chain[1].entry_digest}),witnessRootProvider:cw.lookup,authorityRootProvider:async()=>root,archiveHistoryProvider:async()=>entries,archiveAnchorProvider:async()=>anchor,archiveWitnessRootProvider:aw.lookup};
 const audit=mods=>createIntegratedAuthorityArchiveAuditor({...adapters,...mods}).inspect();
 const reanchor=(history,records=rows)=>({archiveHistoryProvider:async()=>history,archiveAnchorProvider:async()=>({...anchor,revision:history.length,digest:archive.entryDigest(history.at(-1))}),archiveQuery:async()=>({rows:records,rowCount:records.length})});
 return {rows,chain,entries,anchor,entry,audit,reanchor,aw,root,reads:()=>reads,checkpointReads:()=>checkpointReads};
}
test('v11.7 verifies pending and signed consumed records using one read of each source',async()=>{
 const f=fixture(),r=await f.audit();
 assert.equal(r.status,'INTEGRATED_AUTHORITY_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');
 assert.equal(r.archiveRevision,2);assert.equal(r.count,2);assert.equal(r.consumed,1);
 assert.equal(f.reads(),1);assert.equal(f.checkpointReads(),1);
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('v11.7 historical archive rollback is blocked before database read',async()=>{
 const f=fixture();assert.equal((await f.audit({archiveHistoryProvider:async()=>f.entries.slice(0,1)})).status,'INTEGRATED_SUCCESSION_BLOCKED');assert.equal(f.reads(),0);
});
test('v11.7 correctly signed alternate fork is rejected by independent head',async()=>{
 const f=fixture(),fork=f.entry(2,archive.entryDigest(f.entries[0]),[{...f.rows[0],expires_at:'2026-01-01T00:09:00.000000Z'},f.rows[1]],2);
 assert.equal((await f.audit({archiveHistoryProvider:async()=>[f.entries[0],fork]})).status,'INTEGRATED_SUCCESSION_BLOCKED');
});
test('v11.7 forged signature and revoked witness fail closed',async()=>{
 const f=fixture(),entries=structuredClone(f.entries);entries[1].witnesses[0].signature='A'.repeat(86)+'==';
 assert.equal((await f.audit({archiveHistoryProvider:async()=>entries})).status,'INTEGRATED_SUCCESSION_BLOCKED');
 assert.equal((await f.audit({archiveWitnessRootProvider:async({identityId})=>({...f.aw.roots.find(r=>r.identityId===identityId),revoked:true})})).status,'INTEGRATED_SUCCESSION_BLOCKED');
});
test('v11.7 distinct witness identities sharing one public key are rejected',async()=>{
 const f=fixture(),entries=structuredClone(f.entries);
 for(const p of entries){
  if(p.revision===2)p.previousDigest=archive.entryDigest(entries[0]);
  p.witnesses=p.witnesses.map(w=>({...w,signature:sign(null,archive.witnessBytes(p,w),f.aw.pairs[0].privateKey).toString('base64')}));
 }
 const mods=f.reanchor(entries);
 mods.archiveWitnessRootProvider=async({identityId})=>({...f.aw.roots.find(r=>r.identityId===identityId),publicKeyPem:f.aw.roots[0].publicKeyPem});
 assert.equal((await f.audit(mods)).status,'INTEGRATED_SUCCESSION_BLOCKED');
});
test('v11.7 missing, replaced or mutated archive records fail exact snapshot comparison',async()=>{
 const f=fixture();
 for(const rows of [[],f.rows.slice(0,1),[{...f.rows[0],database_id:'db.other'},f.rows[1]],[f.rows[0],{...f.rows[1],report_digest:'0'.repeat(64)}]])
  assert.equal((await f.audit({archiveQuery:async()=>({rows,rowCount:rows.length})})).status,'INTEGRATED_ARCHIVE_DIVERGENCE');
});
test('v11.7 independently anchored but false historical constitutional reference is rejected',async()=>{
 const f=fixture(),genesis=f.entry(1,archive.ZERO,[f.rows[0]],1,'f'.repeat(64)),head=f.entry(2,archive.entryDigest(genesis),f.rows,2);
 assert.equal((await f.audit(f.reanchor([genesis,head]))).status,'INTEGRATED_HISTORICAL_CHECKPOINT_DIVERGENCE');
});
test('v11.7 independently anchored orphan evidence is still blocked',async()=>{
 const f=fixture(),rows=[f.rows[0],{...f.rows[1],issued_challenge:null}],head=f.entry(2,archive.entryDigest(f.entries[0]),rows,2);
 assert.equal((await f.audit(f.reanchor([f.entries[0],head],rows))).status,'INTEGRATED_ARCHIVE_BLOCKED');
});
test('v11.7 independently anchored report with invalid signature or digest is blocked',async()=>{
 const f=fixture();
 for(const row of [{...f.rows[1],report:{...f.rows[1].report,signature:'A'.repeat(86)+'=='}},{...f.rows[1],report_digest:'0'.repeat(64)}]){
  const rows=[f.rows[0],row],head=f.entry(2,archive.entryDigest(f.entries[0]),rows,2);
  assert.equal((await f.audit(f.reanchor([f.entries[0],head],rows))).status,'INTEGRATED_ARCHIVE_BLOCKED');
 }
});
test('v11.7 unavailable source, inconsistent count and revoked authority fail closed',async()=>{
 const f=fixture();
 assert.equal((await f.audit({archiveQuery:async()=>{throw Error('offline');}})).status,'INTEGRATED_ARCHIVE_UNTRUSTED');
 assert.equal((await f.audit({checkpointQuery:async()=>({rows:f.chain,rowCount:99})})).status,'INTEGRATED_ARCHIVE_UNTRUSTED');
 assert.equal((await f.audit({authorityRootProvider:async()=>({...f.root,revoked:true})})).status,'INTEGRATED_ARCHIVE_BLOCKED');
});
