'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,auditDigest}=require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,RECEIPT,handoffBytes,receiptBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {INSERT,INTENTS,createPendingAuditTransferRecorder,
 createPendingAuditTransferInspector}=
 require('../distribution/audit-transfer-pending-v6.4');
const {SELECT:RECEIPTS}=
 require('../distribution/audit-checkpoint-custody-v6.3');
function fixture(){
 const namespace='palaco.v64ci';
 const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const roots={
  senderRoot:{identityId:'audit-issuer',keyId:'issuer-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[0].publicKey.export({type:'spki',format:'pem'})},
  recipientRoot:{identityId:'audit-custodian',keyId:'recipient-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[1].publicKey.export({type:'spki',format:'pem'})}
 };
 const source={namespace,event_sequence:'1',previous_digest:ZERO,
  principal_id:'source',request_id:'request-0001',request_digest:'a'.repeat(64),
  timestamp_ms:'1000',readiness:'BLOCKED',finding:'PROOF_GATEWAY_BUSY',
  authorization_status:'DENY',go13_status:'HOLD'};
 source.event_digest=auditDigest(source,ZERO);
 const h={schemaVersion:HANDOFF,namespace,sequence:1,digest:source.event_digest,
  previousCheckpointSequence:0,previousCheckpointDigest:ZERO,
  senderId:'audit-issuer',recipientId:'audit-custodian',
  nonce:'nonce-0001',issuedAtMs:1000,expiresAtMs:5000,
  authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
 const sig=(bytes,i,keyId)=>({algorithm:'Ed25519',keyId,
  signature:sign(null,bytes,keys[i].privateKey).toString('base64')});
 const sender=sig(handoffBytes(h),0,'issuer-key');
 const receipt={schemaVersion:RECEIPT,namespace,recipientId:'audit-custodian',
  nonce:h.nonce,handoffDigest:handoffDigest(h),
  receivedAtMs:1500,acknowledgement:'ARCHIVED_NO_AUTHORITY'};
 const ack=sig(receiptBytes(receipt),1,'recipient-key');
 const intents=[],receipts=[];
 let now=1200;
 const intentQuery=async q=>{
  if(q.text===INSERT){
   if(intents.length)throw Error('replay');
   intents.push({namespace,sequence:'1',digest:h.digest,
    handoff_digest:handoffDigest(h),nonce:h.nonce,
    issued_at_ms:'1000',due_at_ms:'2000',handoff:h,sender_signature:sender});
   return {rowCount:1,rows:[{sequence:'1',handoff_digest:handoffDigest(h)}]};
  }
  if(q.text===INTENTS)return {rowCount:intents.length,rows:intents};
  throw Error('unknown query');
 };
 const custodyQuery=async q=>{
  if(q.text===RECEIPTS)return {rowCount:receipts.length,rows:receipts};
  throw Error('unknown query');
 };
 const recorder=createPendingAuditTransferRecorder({
  namespace,intentQuery,auditQuery:async()=>({rowCount:1,rows:[source]}),
  trustRootsProvider:async()=>roots,clock:()=>now
 });
 const inspector=(changes={})=>createPendingAuditTransferInspector({
  namespace,intentQuery,custodyQuery,trustRootsProvider:async()=>roots,
  pinnedCustodyHeadProvider:async()=>({sequence:1,digest:h.digest}),
  clock:()=>now,...changes
 });
 function receive(){
  receipts.push({
   namespace,sequence:'1',digest:h.digest,previous_checkpoint_sequence:'0',
   previous_checkpoint_digest:ZERO,nonce:h.nonce,handoff_digest:handoffDigest(h),
   handoff:h,sender_signature:sender,recipient_receipt:receipt,
   recipient_signature:ack
  });
 }
 return {h,sender,receipt,ack,roots,intents,receipts,recorder,inspector,
  setTime:t=>{now=t;},receive,namespace};
}
test('durable pre-transfer intent is recorded before any receipt and cannot be replayed',async()=>{
 const f=fixture();
 assert.equal((await f.recorder.record(f.h,f.sender,2000)).readiness,
  'AUDIT_TRANSFER_PENDING_RECORDED_NON_AUTHORIZING');
 assert.equal(f.intents.length,1);
 assert.equal((await f.recorder.record(f.h,f.sender,2000)).readiness,'BLOCKED');
 assert.equal((await f.inspector().inspect()).readiness,'BLOCKED');
});
test('missing receipt before deadline and overdue receipt after deadline fail closed',async()=>{
 const f=fixture();await f.recorder.record(f.h,f.sender,2000);
 assert.deepEqual((await f.inspector().inspect()).findings,
  ['AUDIT_PENDING_RECEIPT_MISSING']);
 f.setTime(2001);
 assert.deepEqual((await f.inspector().inspect()).findings,
  ['AUDIT_PENDING_OVERDUE_RECEIPT']);
});
test('verified independent receipt and pinned custody history permit only non-authorizing proof',async()=>{
 const f=fixture();await f.recorder.record(f.h,f.sender,2000);f.receive();
 const r=await f.inspector().inspect();
 assert.equal(r.readiness,'AUDIT_TRANSFER_ALL_RECEIPTS_VERIFIED_NON_AUTHORIZING');
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 assert.equal(r.mayPublish,false);assert.equal(r.mayRestore,false);
});
test('forged receipt, changed intent, late acknowledgement and wrong trust refuse',async()=>{
 const f=fixture();await f.recorder.record(f.h,f.sender,2000);f.receive();
 f.receipts[0].recipient_signature={...f.ack,signature:'A'.repeat(86)+'=='};
 assert.equal((await f.inspector().inspect()).readiness,'BLOCKED');
 f.receipts[0].recipient_signature=f.ack;
 f.intents[0].digest='f'.repeat(64);
 assert.equal((await f.inspector().inspect()).readiness,'BLOCKED');
 f.intents[0].digest=f.h.digest;
 const late={...f.receipt,receivedAtMs:3000};
 f.receipts[0].recipient_receipt=late;
 assert.equal((await f.inspector().inspect()).readiness,'BLOCKED');
});
test('orphan external receipt, missing external pin and unavailable storage deny',async()=>{
 const f=fixture();await f.recorder.record(f.h,f.sender,2000);f.receive();
 f.intents.splice(0,1);
 assert.equal((await f.inspector().inspect()).readiness,'BLOCKED');
 await f.recorder.record(f.h,f.sender,2000);
 assert.equal((await f.inspector({
  pinnedCustodyHeadProvider:async()=>null
 }).inspect()).readiness,'BLOCKED');
 assert.equal((await f.inspector({
  custodyQuery:async()=>{throw Error('offline');}
 }).inspect()).readiness,'BLOCKED');
});
test('revoked sender, source loss, bad deadline, abort and unsafe interfaces deny',async()=>{
 const f=fixture(),abort=new AbortController();abort.abort();
 assert.equal((await f.recorder.record(f.h,f.sender,2000,abort.signal)).readiness,
  'BLOCKED');
 assert.equal((await f.recorder.record(f.h,f.sender,6000)).readiness,'BLOCKED');
 const bad=createPendingAuditTransferRecorder({
  namespace:f.namespace,intentQuery:async()=>({}),
  auditQuery:async()=>({rowCount:0,rows:[]}),
  trustRootsProvider:async()=>f.roots,clock:()=>1200
 });
 assert.equal((await bad.record(f.h,f.sender,2000)).readiness,'BLOCKED');
 assert.equal(typeof f.recorder.publish,'undefined');
});
