'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {observationBytes}=require('../distribution/commit-outcome-verification-v7.0');
const {createChallengeRegistry,ISSUE,CONSUME}=require('../distribution/commit-challenge-v7.1');
function fixture(){
 const issued=new Map(),used=new Set();
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:'observer-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 const registry=createChallengeRegistry({
 issueQuery:async({text,values:[challenge,binding]})=>{assert.equal(text,ISSUE);issued.set(challenge,binding);return {rowCount:1,rows:[{challenge,binding}]};},
 consumeQuery:async({text,values:[challenge,binding]})=>{assert.equal(text,CONSUME);if(used.has(challenge)||issued.get(challenge)!==binding)return {rowCount:0,rows:[]};used.add(challenge);return {rowCount:1,rows:[{challenge,binding}]};},
 rootProvider:async()=>roots});
 const target={namespace:'palaco.test',ordinal:1,intentSequence:2,ticketDigest:'a'.repeat(64),intentEntryDigest:'b'.repeat(64)};
 const signBoth=e=>pairs.map((p,i)=>({...e,identityId:roots[i].identityId,keyId:roots[i].keyId,status:'PRESENT',signature:sign(null,observationBytes(e),p.privateKey).toString('base64')}));
 return {registry,target,signBoth,used};
}
test('challenge is unique and concurrent consumption accepts at most one',async()=>{
 const f=fixture(),a=await f.registry.issue(f.target),b=await f.registry.issue(f.target);
 assert.notEqual(a.expected.challenge,b.expected.challenge);
 const o=f.signBoth(a.expected);
 const results=await Promise.all([f.registry.consume(a.expected,o),f.registry.consume(a.expected,o)]);
 assert.equal(results.filter(r=>r.status==='COMMIT_OBSERVED_PENDING_HUMAN_REVIEW').length,1);
 for(const r of results){assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');assert.equal(r.mayRetry,false);}
});
test('foreign binding or unissued challenge never consumes',async()=>{
 const f=fixture(),a=await f.registry.issue(f.target);
 for(const e of [{...a.expected,ordinal:2},{...a.expected,challenge:'f'.repeat(64)}]){
 assert.equal((await f.registry.consume(e,f.signBoth(e))).status,'COMMIT_UNCONFIRMED');
 }
 assert.equal(f.used.size,0);
});
test('invalid signatures do not burn valid challenge',async()=>{
 const f=fixture(),a=await f.registry.issue(f.target),o=f.signBoth(a.expected);
 assert.equal((await f.registry.consume(a.expected,[o[0]])).status,'COMMIT_UNCONFIRMED');
 assert.equal(f.used.size,0);
 assert.equal((await f.registry.consume(a.expected,o)).status,'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW');
});
