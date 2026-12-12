'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO}=require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {INTENTS}=require('../distribution/audit-transfer-pending-v6.4');
const {VERSION,WITNESS,nextDigest,witnessBytes,
 createPendingIntentContinuityVerifier}=
 require('../distribution/pending-intent-continuity-v6.5');
function fixture(){
 const namespace='palaco.v65ci';
 const sender=generateKeyPairSync('ed25519');
 const witness=generateKeyPairSync('ed25519');
 const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
  enabled:true,revoked:false,
  publicKeyPem:sender.publicKey.export({type:'spki',format:'pem'})};
 const witnessRoot={witnessId:'external-witness',keyId:'witness-key',
  enabled:true,revoked:false,
  publicKeyPem:witness.publicKey.export({type:'spki',format:'pem'})};
 const intents=[];let previous=ZERO;
 for(let i=0;i<2;i++){
  const h={schemaVersion:HANDOFF,namespace,sequence:i+1,
   digest:(i+1).toString(16).repeat(64),
   previousCheckpointSequence:i,
   previousCheckpointDigest:i?('1'.repeat(64)):ZERO,
   senderId:'audit-issuer',recipientId:'audit-custodian',
   nonce:'nonce-000'+i,issuedAtMs:1000+i*100,
   expiresAtMs:5000+i*100,authorization:'DENY',go13:'HOLD',
   purpose:'AUDIT_CHECKPOINT_ONLY'};
  const s={algorithm:'Ed25519',keyId:'issuer-key',
   signature:sign(null,handoffBytes(h),sender.privateKey).toString('base64')};
  const row={namespace,sequence:String(i+1),digest:h.digest,
   handoff_digest:handoffDigest(h),nonce:h.nonce,
   issued_at_ms:String(h.issuedAtMs),due_at_ms:String(2000+i*100),
   handoff:h,sender_signature:s};
  previous=nextDigest(previous,row);intents.push(row);
 }
 const prefix=nextDigest(ZERO,intents[0]);
 const checkpoint={schemaVersion:VERSION,namespace,checkpointNumber:1,
  intentCount:2,lastSequence:2,intentChainDigest:previous,
  witnessId:'external-witness',observedAtMs:2500,
  authorization:'DENY',go13:'HOLD',
  purpose:'INDEPENDENT_PENDING_INTENT_OBSERVATION_NO_AUTHORITY'};
 const row={namespace,checkpoint_number:'1',intent_count:'2',
  last_sequence:'2',intent_chain_digest:previous,
  witness_id:'external-witness',key_id:'witness-key',
  observed_at_ms:'2500',signature:sign(null,witnessBytes(checkpoint),
   witness.privateKey).toString('base64')};
 const create=(values=intents,cp=row,overrides={})=>
  createPendingIntentContinuityVerifier({
   namespace,intentQuery:async()=>({rowCount:values.length,rows:values}),
   witnessQuery:async()=>({rowCount:1,rows:[cp]}),
   trustRootsProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot,
   pinnedHeadProvider:async()=>({count:1,sequence:1,digest:prefix}),
   ...overrides
  });
 return {namespace,intents,row,prefix,create,witnessRoot};
}
test('signed witness verifies full history with independently pinned prefix',async()=>{
 const f=fixture(),out=await f.create().inspect();
 assert.equal(out.readiness,'PENDING_INTENT_HISTORY_WITNESSED_NON_AUTHORIZING');
 assert.equal(out.count,2);
 assert.equal(out.authorization,'DENY');assert.equal(out.go13,'HOLD');
 assert.equal(out.mayPublish,false);assert.equal(out.mayRestore,false);
});
test('privileged rollback, omission and reordering fail closed',async()=>{
 const f=fixture();
 for(const rows of [
  f.intents.slice(0,1),f.intents.slice(1),
  [f.intents[1],f.intents[0]]
 ])assert.equal((await f.create(rows).inspect()).readiness,'BLOCKED');
});
test('maliciously recomputed fork still fails independently pinned prefix',async()=>{
 const f=fixture(),rows=structuredClone(f.intents);
 rows[0].due_at_ms='1999';
 const forkPrefix=nextDigest(ZERO,rows[0]);
 rows[1].due_at_ms='2099';
 const forkLast=nextDigest(forkPrefix,rows[1]);
 const fake={...f.row,intent_chain_digest:forkLast};
 assert.deepEqual((await f.create(rows,fake).inspect()).findings,
  ['PENDING_WITNESS_PINNED_HISTORY_FORK']);
});
test('invalid signature and revoked witness or sender keys deny',async()=>{
 const f=fixture();
 for(const overrides of [
  {witnessRootProvider:async()=>({...f.witnessRoot,revoked:true})},
  {witnessRootProvider:async()=>null},
  {trustRootsProvider:async()=>({senderRoot:{enabled:false}})}
 ]){
  assert.equal((await f.create(undefined,undefined,overrides).inspect()).readiness,
   'BLOCKED');
 }
 assert.equal((await f.create(f.intents,{
  ...f.row,signature:'A'.repeat(86)+'=='
 }).inspect()).readiness,'BLOCKED');
});
test('missing witness, invalid pin and unavailable stores block',async()=>{
 const f=fixture();
 for(const overrides of [
  {witnessQuery:async()=>({rowCount:0,rows:[]})},
  {intentQuery:async()=>{throw Error('offline');}},
  {pinnedHeadProvider:async()=>null},
  {pinnedHeadProvider:async()=>({count:1,sequence:1,digest:'f'.repeat(64)})}
 ]){
  assert.equal((await f.create(undefined,undefined,overrides).inspect()).readiness,
   'BLOCKED');
 }
});
test('abort and malformed source records never grant permission',async()=>{
 const f=fixture();
 const controller=new AbortController();controller.abort();
 assert.equal((await f.create().inspect(controller.signal)).readiness,'BLOCKED');
 const tampered=[{...f.intents[0],nonce:'different'},f.intents[1]];
 assert.equal((await f.create(tampered).inspect()).readiness,'BLOCKED');
 assert.equal(typeof f.create().publish,'undefined');
 assert.throws(()=>createPendingIntentContinuityVerifier({
  namespace:f.namespace,intentQuery:async()=>({}),witnessQuery:async()=>({})
 }),TypeError);
});
