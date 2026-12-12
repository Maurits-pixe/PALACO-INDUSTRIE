'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest,inspectSuccession}=require('../distribution/forensic-checkpoint-succession-v8.0');
function fixture(){
 const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots=pairs.map((p,i)=>({identityId:'witness-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 function make(revision,previousDigest,count,consumed,archiveDigest='a'.repeat(64)){
  const p={registryId:'palaco.archive',revision,previousDigest,count,consumed,archiveDigest};
  p.witnesses=roots.map((r,i)=>{const w={identityId:r.identityId,keyId:r.keyId};return {...w,signature:sign(null,witnessBytes(p,w),pairs[i].privateKey).toString('base64')};});
  return p;
 }
 const a=make(1,ZERO,1,0),b=make(2,entryDigest(a),2,1);
 const entries=[a,b],anchor={registryId:a.registryId,revision:2,digest:entryDigest(b)};
 const inspect=(mods={})=>inspectSuccession({registryId:a.registryId,entries,anchor,rootProvider:async q=>roots.find(r=>r.identityId===q.identityId),...mods});
 return {a,b,entries,anchor,roots,make,inspect};
}
test('dual signed succession matches external exact head without authority',async()=>{
 const r=await fixture().inspect();assert.equal(r.status,'SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW');
 assert.equal(r.revision,2);assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('truncation, reordered history and alternate signed fork cannot match head',async()=>{
 const f=fixture();
 for(const entries of [[f.a],[f.b,f.a],[f.a,f.make(2,entryDigest(f.a),2,1,'b'.repeat(64))]])
 assert.notEqual((await f.inspect({entries})).status,'SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW');
});
test('validly signed regression in counts is rejected',async()=>{
 const f=fixture(),b=f.make(2,entryDigest(f.a),0,0);
 assert.equal((await f.inspect({entries:[f.a,b],anchor:{...f.anchor,digest:entryDigest(b)}})).status,'SUCCESSION_DIVERGENCE');
});
test('revoked key and unavailable external anchor fail closed',async()=>{
 const f=fixture();
 assert.equal((await f.inspect({anchor:null})).status,'SUCCESSION_UNTRUSTED');
 assert.equal((await f.inspect({rootProvider:async q=>({...f.roots.find(r=>r.identityId===q.identityId),revoked:true})})).status,'SUCCESSION_UNTRUSTED');
});
test('tampering with historical signature invalidates chain',async()=>{
 const f=fixture(),a={...f.a,witnesses:[{...f.a.witnesses[0],signature:'A'.repeat(86)+'=='},f.a.witnesses[1]]};
 assert.notEqual((await f.inspect({entries:[a,f.b]})).status,'SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW');
});
