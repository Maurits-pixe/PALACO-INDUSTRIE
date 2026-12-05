'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {snapshot,checkpointBytes,inspectCheckpoint}=require('../distribution/commit-challenge-checkpoint-v7.2');
function fixture(){
 const rows=[{challenge:'a'.repeat(64),binding:'b'.repeat(64),consumed:true},{challenge:'c'.repeat(64),binding:'d'.repeat(64),consumed:false}];
 const pair=generateKeyPairSync('ed25519');
 const root={keyId:'external-1',enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
 const pin={registryId:'palaco.challenge',revision:4,...snapshot(rows),keyId:root.keyId};
 pin.signature=sign(null,checkpointBytes(pin),pair.privateKey).toString('base64');
 return {registryId:pin.registryId,rows,pin,root,minimumRevision:4};
}
test('exact signed checkpoint remains non-authorizing',()=>{
 const r=inspectCheckpoint(fixture());assert.equal(r.status,'CHECKPOINT_MATCH_PENDING_HUMAN_REVIEW');
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('restored consumption, missing issuance and changed binding diverge',()=>{
 const f=fixture();
 for(const rows of [[{...f.rows[0],consumed:false},f.rows[1]],f.rows.slice(0,1),[{...f.rows[0],binding:'e'.repeat(64)},f.rows[1]]])
 assert.equal(inspectCheckpoint({...f,rows}).status,'CHECKPOINT_DIVERGENCE');
});
test('stale revision, foreign registry, forged signature and revoked key fail closed',()=>{
 const f=fixture();
 for(const mods of [{minimumRevision:5},{registryId:'palaco.other'},{pin:{...f.pin,signature:'A'.repeat(86)+'=='}},{root:{...f.root,revoked:true}}])
 assert.equal(inspectCheckpoint({...f,...mods}).status,'CHECKPOINT_UNTRUSTED');
});
test('malformed, unordered, duplicate and oversized snapshots are rejected',()=>{
 const f=fixture();
 for(const rows of [[...f.rows].reverse(),[f.rows[0],f.rows[0]],[{...f.rows[0],consumed:'true'}],Array(10001).fill(f.rows[0])])
 assert.equal(inspectCheckpoint({...f,rows}).status,'CHECKPOINT_UNTRUSTED');
});
