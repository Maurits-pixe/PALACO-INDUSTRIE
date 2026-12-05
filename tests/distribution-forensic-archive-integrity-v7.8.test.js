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

const {SELECT,createForensicArchiveAuditor}=require('../distribution/forensic-archive-integrity-v7.8');
function archive(){
 const f=fixture(),r=f.record;
 const row={challenge:r.challenge,issued_binding:r.binding,consumed_binding:r.binding,proof_challenge:r.challenge,proof_binding:r.binding,checkpoint_digest:r.checkpoint_digest,checkpoint_revision:r.checkpoint_revision,proof_digest:r.proof_digest,dossier_challenge:r.challenge,dossier:f.dossier};
 const pending={challenge:'f'.repeat(64),issued_binding:'a'.repeat(64),consumed_binding:null,proof_challenge:null,proof_binding:null,checkpoint_digest:null,checkpoint_revision:null,proof_digest:null,dossier_challenge:null,dossier:null};
 const audit=(rows,opts={})=>createForensicArchiveAuditor({registryId:f.registryId,readQuery:async q=>{assert.equal(q.text,SELECT);return {rowCount:rows.length,rows};},trustProvider:async()=>f,...opts}).audit();
 return {row,pending,audit};
}
test('complete archive and unconsumed issuance remain non-authorizing',async()=>{
 const f=archive(),r=await f.audit([f.row,f.pending]);
 assert.equal(r.status,'ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW');
 assert.equal(r.checked,1);assert.equal(r.pending,1);assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
});
test('missing issuance, proof, dossier or inconsistent binding is detected',async()=>{
 const f=archive();
 for(const mod of [{issued_binding:null},{proof_challenge:null},{dossier:null},{consumed_binding:'a'.repeat(64)}]){
 const r=await f.audit([{...f.row,...mod}]);assert.equal(r.status,'ARCHIVE_DIVERGENCE');assert.equal(r.checked,0);
 }
});
test('orphan proof and tampered digest are rejected',async()=>{
 const f=archive();
 for(const row of [{...f.pending,proof_digest:'a'.repeat(64)},{...f.row,proof_digest:'a'.repeat(64)}]){
 const r=await f.audit([row]);assert.equal(r.status,'ARCHIVE_DIVERGENCE');
 }
});
test('duplicate rows, untrusted provider and oversized archive fail closed',async()=>{
 const f=archive();
 for(const rows of [[f.row,f.row],Array(10001).fill(f.row)])assert.equal((await f.audit(rows)).status,'ARCHIVE_UNTRUSTED');
 assert.equal((await f.audit([f.row],{trustProvider:async()=>{throw Error('offline');}})).status,'ARCHIVE_UNTRUSTED');
});
