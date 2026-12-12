'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {observationBytes,assessCommitOutcome}=require('../distribution/commit-outcome-verification-v7.0');
function fixture(){
 const expected={namespace:'palaco.test',ordinal:1,intentSequence:2,
 ticketDigest:'a'.repeat(64),intentEntryDigest:'b'.repeat(64),challenge:'c'.repeat(64)};
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:'observer-'+i,keyId:'key-'+i,enabled:true,revoked:false,
 publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 const observations=pairs.map((p,i)=>({...expected,identityId:roots[i].identityId,keyId:roots[i].keyId,
 status:'PRESENT',signature:sign(null,observationBytes(expected),p.privateKey).toString('base64')}));
 return {expected,roots,observations};
}
test('two distinct signed observations require human review',()=>{
 const f=fixture(),r=assessCommitOutcome(f.expected,f.observations,f.roots);
 assert.equal(r.status,'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('missing, conflicting, stale challenge, revoked or forged evidence remains uncertain',()=>{
 const f=fixture();
 for(const obs of [[],[f.observations[0]], [f.observations[0],{...f.observations[1],status:'ABSENT'}],
 [f.observations[0],{...f.observations[1],challenge:'d'.repeat(64)}],
 [f.observations[0],{...f.observations[1],signature:f.observations[0].signature}]]){
 const r=assessCommitOutcome(f.expected,obs,f.roots);
 assert.equal(r.status,'COMMIT_UNCONFIRMED');assert.equal(r.mayRetry,false);
 }
 assert.equal(assessCommitOutcome(f.expected,f.observations,[f.roots[0],{...f.roots[1],revoked:true}]).status,'COMMIT_UNCONFIRMED');
});
test('duplicated key cannot count as two observers',()=>{
 const f=fixture();
 const root={...f.roots[0],identityId:'alias',keyId:'alias-key'};
 const o={...f.observations[0],identityId:'alias',keyId:'alias-key'};
 assert.equal(assessCommitOutcome(f.expected,[f.observations[0],o],[f.roots[0],root]).status,'COMMIT_UNCONFIRMED');
});
