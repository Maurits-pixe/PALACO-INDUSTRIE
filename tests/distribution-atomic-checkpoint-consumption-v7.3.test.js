'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign,createHash}=require('node:crypto');
const {observationBytes}=require('../distribution/commit-outcome-verification-v7.0');
const {SELECT,snapshot,checkpointBytes}=require('../distribution/commit-challenge-checkpoint-v7.2');
const {LOCK,CONSUME,createAtomicCheckpointGate}=require('../distribution/atomic-checkpoint-consumption-v7.3');
function fixture(mode){
 const target={namespace:'palaco.test',ordinal:1,intentSequence:2,ticketDigest:'a'.repeat(64),intentEntryDigest:'b'.repeat(64),challenge:'c'.repeat(64)};
 const bytes=observationBytes(target),binding=createHash('sha256').update(bytes).digest('hex');
 const pairs=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
 const roots=pairs.map((p,i)=>({identityId:'observer-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 const observations=pairs.slice(0,2).map((p,i)=>({...target,identityId:roots[i].identityId,keyId:roots[i].keyId,status:'PRESENT',signature:sign(null,bytes,p.privateKey).toString('base64')}));
 const rows=[{challenge:target.challenge,binding,consumed:false}];
 const pin={registryId:'palaco.challenge',revision:1,...snapshot(rows),keyId:roots[2].keyId};
 pin.signature=sign(null,checkpointBytes(pin),pairs[2].privateKey).toString('base64');
 const calls=[],released=[];
 const client={async query(sql,values){
  calls.push(sql);
  if(sql===SELECT){const r=mode==='rollback'?[]:rows;return {rows:r,rowCount:r.length};}
  if(sql===CONSUME){assert.deepEqual(values.slice(0,4),[target.challenge,binding,pin.digest,pin.revision]);assert.match(values[4],/^[a-f0-9]{64}$/);const dossier=JSON.parse(values[5]);assert.deepEqual(dossier.expected,target);assert.deepEqual(dossier.observations,observations);assert.deepEqual(dossier.pin,pin);assert.deepEqual(dossier.rows,rows);return mode==='replay'?{rows:[],rowCount:0}:{rows:[{challenge:target.challenge,binding}],rowCount:1};}
  if(sql==='COMMIT'&&mode==='lost')throw Error('connection lost');
  return {};
 },release(discard){released.push(discard);}};
 const gate=createAtomicCheckpointGate({registryId:pin.registryId,connect:async()=>client,rootProvider:async()=>roots.slice(0,2),checkpointProvider:async()=>({pin,root:roots[2],minimumRevision:1})});
 return {gate,target,observations,calls,released};
}
test('lock precedes snapshot and consumption in same transaction',async()=>{
 const f=fixture(),r=await f.gate.consume(f.target,f.observations);
 assert.equal(r.status,'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
 assert.deepEqual(f.calls,['BEGIN ISOLATION LEVEL READ COMMITTED',"SET LOCAL lock_timeout = '5s'","SET LOCAL statement_timeout = '10s'",LOCK,SELECT,CONSUME,'COMMIT']);
 assert.deepEqual(f.released,[false]);assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
});
test('checkpoint divergence rolls back before consumption',async()=>{
 const f=fixture('rollback'),r=await f.gate.consume(f.target,f.observations);
 assert.equal(r.status,'CHECKPOINT_BLOCKED');assert.ok(!f.calls.includes(CONSUME));assert.equal(f.calls.at(-1),'ROLLBACK');
});
test('duplicate consumption never commits',async()=>{
 const f=fixture('replay'),r=await f.gate.consume(f.target,f.observations);
 assert.equal(r.status,'COMMIT_UNCONFIRMED');assert.equal(f.calls.at(-1),'ROLLBACK');
});
test('lost commit response discards connection without retry',async()=>{
 const f=fixture('lost'),r=await f.gate.consume(f.target,f.observations);
 assert.equal(r.status,'COMMIT_UNCONFIRMED');assert.equal(r.mayRetry,false);
 assert.equal(f.calls.filter(x=>x===CONSUME).length,1);assert.deepEqual(f.released,[true]);assert.equal(f.calls.at(-1),'COMMIT');
});
