'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {ZERO,auditDigest,createChainedAuditVerifier,createChainedAuditWriter}=
 require('../distribution/proof-audit-chain-v6.2');
const namespace='palaco.audit-v62';
function fixture(){
 let prior=ZERO;
 const rows=Array.from({length:3},(_,i)=>{
  const row={namespace,event_sequence:String(i+1),previous_digest:prior,
   principal_id:'restricted-reviewer',request_id:'request-000'+i,
   request_digest:String(i+1).repeat(64),timestamp_ms:String(1000+i),
   readiness:i===1?'BLOCKED':'PROOF_GATEWAY_VERIFIED_NON_AUTHORIZING',
   finding:i===1?'PROOF_GATEWAY_BUSY':null,
   authorization_status:'DENY',go13_status:'HOLD'};
  row.event_digest=auditDigest(row,prior);prior=row.event_digest;
  return row;
 });
 const inspect=(events=rows,pin={
  sequence:2,digest:rows[1].event_digest
 },overrides={})=>createChainedAuditVerifier({
  namespace,query:async()=>({rowCount:events.length,rows:events}),
  pinnedHeadProvider:async()=>pin,...overrides
 });
 return {rows,inspect};
}
test('complete audit including BUSY rejection verifies against independent prefix pin',async()=>{
 const f=fixture(),r=await f.inspect().inspect();
 assert.equal(r.readiness,'PROOF_AUDIT_CHAIN_VERIFIED_NON_AUTHORIZING');
 assert.equal(r.sequence,3);
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 assert.equal(r.mayPublish,false);assert.equal(r.mayRestore,false);
});
test('missing, reordered or overwritten audit rows are rejected',async()=>{
 const f=fixture();
 for(const rows of [
  f.rows.slice(1),[f.rows[1],f.rows[0],f.rows[2]],
  [f.rows[0],f.rows[2]],
  [f.rows[0],{...f.rows[1],finding:'PROOF_GATEWAY_RATE_LIMIT'},f.rows[2]],
  [f.rows[0],{...f.rows[1],event_digest:'f'.repeat(64)},f.rows[2]]
 ]){
  assert.equal((await f.inspect(rows).inspect()).readiness,'BLOCKED');
 }
});
test('restored database and colluding replacement history cannot override prior pin',async()=>{
 const f=fixture();
 assert.deepEqual((await f.inspect(f.rows.slice(0,1)).inspect()).findings,
  ['AUDIT_CHAIN_ROLLBACK_OR_FORK']);
 const modified=structuredClone(f.rows);
 modified[0].readiness='BLOCKED';
 modified[0].finding='PROOF_GATEWAY_BUSY';
 modified[0].event_digest=auditDigest(modified[0],ZERO);
 modified[1].previous_digest=modified[0].event_digest;
 modified[1].event_digest=auditDigest(modified[1],modified[0].event_digest);
 modified[2].previous_digest=modified[1].event_digest;
 modified[2].event_digest=auditDigest(modified[2],modified[1].event_digest);
 assert.deepEqual((await f.inspect(modified).inspect()).findings,
  ['AUDIT_CHAIN_ROLLBACK_OR_FORK']);
});
test('missing, malformed or unavailable pin is a hard block',async()=>{
 const f=fixture();
 for(const pin of [null,{sequence:0,digest:'a'.repeat(64)},
  {sequence:2,digest:'x'}, {sequence:9,digest:'a'.repeat(64)}]){
  assert.equal((await f.inspect(f.rows,pin).inspect()).readiness,'BLOCKED');
 }
 assert.equal((await f.inspect(f.rows,undefined,{
  pinnedHeadProvider:async()=>{throw Error('offline');}
 }).inspect()).readiness,'BLOCKED');
});
test('writer accepts only trusted nonauthorizing audit schema and checked receipt',async()=>{
 const calls=[];
 const writer=createChainedAuditWriter({namespace,query:async q=>{
  calls.push(q);return {rowCount:1,rows:[{
   event_sequence:'1',event_digest:'a'.repeat(64)}]};
 }});
 const event={schemaVersion:'palaco.distribution.proof-verification-audit.v1',
  namespace,principalId:'reviewer',requestId:'request-001',
  requestDigest:'c'.repeat(64),timestampMs:2000,readiness:'BLOCKED',
  finding:'PROOF_GATEWAY_BUSY',authorization:'DENY',go13:'HOLD'};
 assert.equal(await writer.append(event),true);
 assert.equal(calls.length,1);
 assert.equal(await writer.append({...event,authorization:'ALLOW'}),false);
 assert.equal(await writer.append({...event,namespace:'palaco.other'}),false);
 assert.equal(typeof writer.delete,'undefined');
});
test('audit failure, oversized audit, abort and invalid constructor block',async()=>{
 const f=fixture(),controller=new AbortController();controller.abort();
 assert.equal((await f.inspect().inspect(controller.signal)).readiness,'BLOCKED');
 assert.equal((await f.inspect(f.rows,undefined,{
  query:async()=>{throw Error('offline');}
 }).inspect()).readiness,'BLOCKED');
 assert.throws(()=>createChainedAuditVerifier({
  namespace,query:async()=>({})
 }),TypeError);
 assert.equal(auditDigest({...f.rows[0],authorization_status:'ALLOW'},ZERO),null);
});
