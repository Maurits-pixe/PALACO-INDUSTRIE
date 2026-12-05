'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest}=require('../distribution/attestation-checkpoint-succession-v9.7');
const {snapshot}=require('../distribution/attestation-archive-checkpoint-v9.6');
const {createSuccessionArchiveAuditor}=require('../distribution/attestation-succession-archive-audit-v9.8');
const registryId='palaco.attestation';
function fixture(){
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:'witness-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 function entry(revision,previousDigest,rows){
  const s=snapshot(rows),p={registryId,revision,previousDigest,archiveDigest:s.digest,count:s.count,consumed:s.consumed};
  p.witnesses=roots.map((r,i)=>{const w={identityId:r.identityId,keyId:r.keyId};return {...w,signature:sign(null,witnessBytes(p,w),pairs[i].privateKey).toString('base64')};});
  return p;
 }
 const row={challenge:'a'.repeat(64),issued_challenge:'a'.repeat(64),issued_database_id:'db.test',issued_at:'2026-01-01T00:00:00Z',expires_at:'2026-01-01T00:10:00Z',receipt_challenge:null,database_id:null,report_digest:null,recorded_at:null,evidence_challenge:null,report:null,within_window:null};
 const rows=[row],genesis=entry(1,ZERO,[]),head=entry(2,entryDigest(genesis),rows),entries=[genesis,head],anchor={registryId,revision:2,digest:entryDigest(head)};
 let reads=0;
 const adapters={registryId,readQuery:async()=>{reads++;return {rows,rowCount:rows.length};},historyProvider:async()=>entries,anchorProvider:async()=>anchor,witnessRootProvider:async({identityId})=>roots.find(r=>r.identityId===identityId),evidenceRootProvider:async()=>{throw Error('unexpected evidence lookup');}};
 const audit=mods=>createSuccessionArchiveAuditor({...adapters,...mods}).audit();
 return {roots,rows,entries,anchor,entry,audit,reads:()=>reads};
}
test('exact independently anchored history and snapshot pass without authorization',async()=>{
 const f=fixture(),r=await f.audit();
 assert.equal(r.status,'INTEGRATED_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');
 assert.equal(r.revision,2);assert.equal(r.count,1);assert.equal(f.reads(),1);
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('historical rollback is rejected before archive read',async()=>{
 const f=fixture();assert.equal((await f.audit({historyProvider:async()=>f.entries.slice(0,1)})).status,'INTEGRATED_SUCCESSION_BLOCKED');assert.equal(f.reads(),0);
});
test('validly signed alternative fork cannot match pinned head',async()=>{
 const f=fixture(),other=[{...f.rows[0],issued_database_id:'db.other'}];
 const fork=f.entry(2,entryDigest(f.entries[0]),other);
 assert.equal((await f.audit({historyProvider:async()=>[f.entries[0],fork]})).status,'INTEGRATED_SUCCESSION_BLOCKED');assert.equal(f.reads(),0);
});
test('wrong anchor, forged signature and revoked witness fail closed',async()=>{
 const f=fixture();
 assert.equal((await f.audit({anchorProvider:async()=>({...f.anchor,digest:ZERO})})).status,'INTEGRATED_SUCCESSION_BLOCKED');
 const entries=structuredClone(f.entries);entries[1].witnesses[0].signature='A'.repeat(86)+'==';
 assert.equal((await f.audit({historyProvider:async()=>entries})).status,'INTEGRATED_SUCCESSION_BLOCKED');
 assert.equal((await f.audit({witnessRootProvider:async({identityId})=>({...f.roots.find(r=>r.identityId===identityId),revoked:true})})).status,'INTEGRATED_SUCCESSION_BLOCKED');
 assert.equal(f.reads(),0);
});
test('archive rollback and same-count substitution are rejected',async()=>{
 const f=fixture();
 for(const rows of [[],[{...f.rows[0],issued_database_id:'db.other'}]])assert.equal((await f.audit({readQuery:async()=>({rows,rowCount:rows.length})})).status,'INTEGRATED_ARCHIVE_DIVERGENCE');
});
test('even a correctly anchored inconsistent archive is blocked',async()=>{
 const f=fixture(),rows=[{...f.rows[0],receipt_challenge:f.rows[0].challenge}];
 const head=f.entry(2,entryDigest(f.entries[0]),rows);
 const r=await f.audit({historyProvider:async()=>[f.entries[0],head],anchorProvider:async()=>({...f.anchor,digest:entryDigest(head)}),readQuery:async()=>({rows,rowCount:rows.length})});
 assert.equal(r.status,'INTEGRATED_ARCHIVE_BLOCKED');
 assert.equal(r.authorization,'DENY');
});
test('unavailable or inconsistent read source is untrusted',async()=>{
 const f=fixture();
 assert.equal((await f.audit({readQuery:async()=>{throw Error('offline');}})).status,'INTEGRATED_ARCHIVE_UNTRUSTED');
 assert.equal((await f.audit({readQuery:async()=>({rows:f.rows,rowCount:2})})).status,'INTEGRATED_ARCHIVE_UNTRUSTED');
});
