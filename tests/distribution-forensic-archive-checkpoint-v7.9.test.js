'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {archiveSnapshot,checkpointBytes,createAnchoredArchiveAuditor}=require('../distribution/forensic-archive-checkpoint-v7.9');
function fixture(){
 const rows=[{challenge:'a'.repeat(64),issued_binding:'b'.repeat(64),consumed_binding:null,proof_challenge:null,proof_binding:null,checkpoint_digest:null,checkpoint_revision:null,proof_digest:null,dossier_challenge:null,dossier:null}];
 const pair=generateKeyPairSync('ed25519');
 const root={keyId:'anchor-1',enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
 const pin={registryId:'palaco.archive',revision:3,keyId:root.keyId,...archiveSnapshot(rows)};
 pin.signature=sign(null,checkpointBytes(pin),pair.privateKey).toString('base64');
 const audit=(input=rows,trust={pin,root,minimumRevision:3})=>createAnchoredArchiveAuditor({registryId:pin.registryId,readQuery:async()=>({rows:input,rowCount:input.length}),trustProvider:async()=>{throw Error('unexpected');},checkpointProvider:async()=>trust}).audit();
 return {rows,root,pin,audit};
}
test('signed exact snapshot remains non-authorizing',async()=>{
 const f=fixture(),r=await f.audit();
 assert.equal(r.status,'ANCHORED_ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');
 assert.equal(r.pending,1);assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('complete archive loss and altered bindings diverge',async()=>{
 const f=fixture();
 for(const rows of [[],[{...f.rows[0],issued_binding:'c'.repeat(64)}]])
 assert.equal((await f.audit(rows)).status,'ARCHIVE_CHECKPOINT_DIVERGENCE');
});
test('stale pin, forged signature and revoked key fail closed',async()=>{
 const f=fixture();
 for(const trust of [{pin:f.pin,root:f.root,minimumRevision:4},{pin:{...f.pin,signature:'A'.repeat(86)+'=='},root:f.root,minimumRevision:3},{pin:f.pin,root:{...f.root,revoked:true},minimumRevision:3}])
 assert.equal((await f.audit(f.rows,trust)).status,'ARCHIVE_CHECKPOINT_UNTRUSTED');
});
test('digest binds dossier contents with canonical object ordering',()=>{
 const f=fixture(),r=f.rows[0];
 assert.equal(archiveSnapshot([{...r,dossier:{a:1,b:2}}]).digest,archiveSnapshot([{...r,dossier:{b:2,a:1}}]).digest);
 assert.notEqual(archiveSnapshot([{...r,dossier:{a:1}}]).digest,archiveSnapshot([{...r,dossier:{a:2}}]).digest);
 assert.throws(()=>archiveSnapshot([r,r]));
});
