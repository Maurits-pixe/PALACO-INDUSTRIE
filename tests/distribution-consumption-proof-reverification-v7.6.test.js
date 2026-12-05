'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign,createHash}=require('node:crypto');
const {observationBytes}=require('../distribution/commit-outcome-verification-v7.0');
const {snapshot,checkpointBytes}=require('../distribution/commit-challenge-checkpoint-v7.2');
const {reverifyConsumption}=require('../distribution/consumption-proof-reverification-v7.6');
const hash=b=>createHash('sha256').update(b).digest('hex');
function fixture(){
 const expected={namespace:'palaco.test',ordinal:1,intentSequence:2,ticketDigest:'a'.repeat(64),intentEntryDigest:'b'.repeat(64),challenge:'c'.repeat(64)};
 const pairs=Array.from({length:3},()=>generateKeyPairSync('ed25519'));
 const roots=pairs.map((p,i)=>({identityId:'observer-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
 const bytes=observationBytes(expected),binding=hash(bytes);
 const observations=pairs.slice(0,2).map((p,i)=>({...expected,identityId:roots[i].identityId,keyId:roots[i].keyId,status:'PRESENT',signature:sign(null,bytes,p.privateKey).toString('base64')}));
 const rows=[{challenge:expected.challenge,binding,consumed:false}];
 const pin={registryId:'palaco.challenge',revision:4,...snapshot(rows),keyId:roots[2].keyId};
 pin.signature=sign(null,checkpointBytes(pin),pairs[2].privateKey).toString('base64');
 const record={challenge:expected.challenge,binding,checkpoint_digest:pin.digest,checkpoint_revision:'4',proof_digest:hash(JSON.stringify(['PALACO-CONSUMPTION-PROOF-V7.5',binding,pin.digest,pin.revision,pin.keyId,pin.signature,observations.map(o=>[o.identityId,o.keyId,o.signature])]))};
 return {dossier:{expected,observations,pin,rows},record,registryId:pin.registryId,observerRoots:roots.slice(0,2),checkpointRoot:roots[2],minimumRevision:4};
}
test('independent evidence reproduces stored digest without authority',()=>{
 const r=reverifyConsumption(fixture());assert.equal(r.status,'PROOF_REVERIFIED_PENDING_HUMAN_REVIEW');
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('tampered record fields fail closed',()=>{
 const f=fixture();
 for(const k of ['challenge','binding','checkpoint_digest','checkpoint_revision','proof_digest'])
 assert.equal(reverifyConsumption({...f,record:{...f.record,[k]:'0'}}).status,'PROOF_UNTRUSTED');
});
test('forged signature, changed snapshot and revoked key fail closed',()=>{
 const f=fixture(),d=f.dossier;
 for(const dossier of [{...d,observations:[{...d.observations[0],signature:'A'.repeat(86)+'=='},d.observations[1]]},{...d,rows:[]},{...d,pin:{...d.pin,revision:5}}])
 assert.equal(reverifyConsumption({...f,dossier}).status,'PROOF_UNTRUSTED');
 assert.equal(reverifyConsumption({...f,checkpointRoot:{...f.checkpointRoot,revoked:true}}).status,'PROOF_UNTRUSTED');
 assert.equal(reverifyConsumption({...f,minimumRevision:5}).status,'PROOF_UNTRUSTED');
});
test('missing dossier or external roots cannot produce evidence',()=>{
 const f=fixture();
 assert.equal(reverifyConsumption({...f,dossier:null}).status,'PROOF_UNTRUSTED');
 assert.equal(reverifyConsumption({...f,observerRoots:[]}).status,'PROOF_UNTRUSTED');
});
