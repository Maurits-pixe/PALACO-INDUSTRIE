'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,auditDigest,createChainedAuditVerifier}=
 require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,RECEIPT,handoffBytes,receiptBytes,handoffDigest,
 verifySignedAuditCheckpointTransfer}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {createAuditCheckpointReceiver,createAuditCustodyObserver,INSERT,SELECT}=
 require('../distribution/audit-checkpoint-custody-v6.3');
function fixture(){
 const namespace='palaco.v63ci';
 const issuer=generateKeyPairSync('ed25519'),recipient=generateKeyPairSync('ed25519');
 const roots={
  senderRoot:{identityId:'source-issuer',keyId:'issuer-key',enabled:true,
   revoked:false,publicKeyPem:issuer.publicKey.export({type:'spki',format:'pem'})},
  recipientRoot:{identityId:'external-custodian',keyId:'recipient-key',
   enabled:true,revoked:false,
   publicKeyPem:recipient.publicKey.export({type:'spki',format:'pem'})}
 };
 let prev=ZERO;
 const rows=[0,1].map(i=>{
  const row={namespace,event_sequence:String(i+1),previous_digest:prev,
   principal_id:'restricted-user',request_id:'request-000'+i,
   request_digest:(i+1).toString(16).repeat(64),
   timestamp_ms:String(1000+i),readiness:'BLOCKED',
   finding:'PROOF_GATEWAY_BUSY',authorization_status:'DENY',
   go13_status:'HOLD'};
  row.event_digest=auditDigest(row,prev);prev=row.event_digest;
  return row;
 });
 const handoff={
  schemaVersion:HANDOFF,namespace,sequence:2,digest:prev,
  previousCheckpointSequence:0,previousCheckpointDigest:ZERO,
  senderId:'source-issuer',recipientId:'external-custodian',
  nonce:'checkpoint-2',issuedAtMs:1000,expiresAtMs:5000,
  authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'
 };
 const receipt={schemaVersion:RECEIPT,namespace,recipientId:'external-custodian',
  nonce:handoff.nonce,handoffDigest:handoffDigest(handoff),
  receivedAtMs:1500,acknowledgement:'ARCHIVED_NO_AUTHORITY'};
 const signature=(bytes,key,id)=>({algorithm:'Ed25519',keyId:id,
  signature:sign(null,bytes,key.privateKey).toString('base64')});
 const senderSignature=signature(handoffBytes(handoff),issuer,'issuer-key');
 const recipientSignature=signature(receiptBytes(receipt),recipient,'recipient-key');
 const stored=[];
 const custodyQuery=async q=>{
  if(q.text===INSERT){
   if(stored.length)throw Error('duplicate');
   stored.push({
    namespace,sequence:String(handoff.sequence),digest:handoff.digest,
    previous_checkpoint_sequence:'0',
    previous_checkpoint_digest:ZERO,nonce:handoff.nonce,
    handoff_digest:handoffDigest(handoff),handoff,
    sender_signature:senderSignature,recipient_receipt:receipt,
    recipient_signature:recipientSignature
   });
   return {rowCount:1,rows:[{sequence:'2',digest:handoff.digest,
    nonce:handoff.nonce}]};
  }
  if(q.text===SELECT)return {rowCount:stored.length,rows:stored};
  throw Error('unknown query');
 };
 const auditQuery=async()=>({rowCount:rows.length,rows});
 const receiver=createAuditCheckpointReceiver({
  namespace,auditQuery,custodyQuery,clock:()=>1600,
  trustRootsProvider:async()=>roots
 });
 const observer=(options={})=>createAuditCustodyObserver({
  namespace,custodyQuery,trustRootsProvider:async()=>roots,
  pinnedHeadProvider:async()=>({sequence:2,digest:handoff.digest}),
  ...options
 });
 return {namespace,roots,rows,stored,handoff,receipt,senderSignature,
  recipientSignature,receiver,observer,custodyQuery,auditQuery};
}
test('two independent Ed25519 signatures bind external audit custody transfer',()=>{
 const f=fixture(),r=verifySignedAuditCheckpointTransfer(
  f.handoff,f.senderSignature,f.receipt,f.recipientSignature,{
   ...f.roots,nowMs:1600
  });
 assert.equal(r.readiness,'AUDIT_CHECKPOINT_TRANSFER_VERIFIED_NON_AUTHORIZING');
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 assert.equal(r.mayPublish,false);
});
test('tampered handoff, receipt, expired handoff and forged signatures deny',()=>{
 const f=fixture(),base=[f.handoff,f.senderSignature,
  f.receipt,f.recipientSignature];
 for(const pair of [
  [0,{...f.handoff,digest:'f'.repeat(64)}],
  [0,{...f.handoff,authorization:'ALLOW'}],
  [1,{...f.senderSignature,signature:'A'.repeat(86)+'=='}],
  [2,{...f.receipt,acknowledgement:'AUTHORIZED'}],
  [3,{...f.recipientSignature,signature:'A'.repeat(86)+'=='}]
 ]){
  const args=[...base];args[pair[0]]=pair[1];
  assert.equal(verifySignedAuditCheckpointTransfer(...args,{
   ...f.roots,nowMs:1600
  }).readiness,'BLOCKED');
 }
 assert.equal(verifySignedAuditCheckpointTransfer(...base,{
  ...f.roots,nowMs:6000
 }).readiness,'BLOCKED');
});
test('receiver validates complete audit source then records immutable evidence',async()=>{
 const f=fixture();
 const result=await f.receiver.receive(
  f.handoff,f.senderSignature,f.receipt,f.recipientSignature);
 assert.equal(result.readiness,'AUDIT_CHECKPOINT_CUSTODIED_NON_AUTHORIZING');
 assert.equal((await f.observer().inspect()).readiness,
  'AUDIT_CUSTODY_HISTORY_VERIFIED_NON_AUTHORIZING');
 assert.equal((await f.receiver.receive(
  f.handoff,f.senderSignature,f.receipt,f.recipientSignature)).readiness,
  'BLOCKED');
});
test('missing handoff, missing recipient or revoked independent trust denies',async()=>{
 const f=fixture();
 assert.equal((await f.observer().inspect()).readiness,'BLOCKED');
 assert.equal((await f.receiver.receive(f.handoff,f.senderSignature,
  null,f.recipientSignature)).readiness,'BLOCKED');
 const revoked=createAuditCheckpointReceiver({
  namespace:f.namespace,auditQuery:f.auditQuery,custodyQuery:f.custodyQuery,
  clock:()=>1600,trustRootsProvider:async()=>({
   ...f.roots,recipientRoot:{...f.roots.recipientRoot,revoked:true}
  })
 });
 assert.equal((await revoked.receive(f.handoff,f.senderSignature,
  f.receipt,f.recipientSignature)).readiness,'BLOCKED');
 assert.equal(f.stored.length,0);
});
test('observer detects missing receipt, tampered signature, forked pin and rollback',async()=>{
 const f=fixture();
 await f.receiver.receive(f.handoff,f.senderSignature,
  f.receipt,f.recipientSignature);
 f.stored[0].recipient_signature={...f.recipientSignature,
  signature:'A'.repeat(86)+'=='};
 assert.equal((await f.observer().inspect()).readiness,'BLOCKED');
 f.stored[0].recipient_signature=f.recipientSignature;
 assert.deepEqual((await f.observer({
  pinnedHeadProvider:async()=>({sequence:2,digest:'f'.repeat(64)})
 }).inspect()).findings,['AUDIT_CUSTODY_ROLLBACK_OR_FORK']);
 f.stored.length=0;
 assert.equal((await f.observer().inspect()).readiness,'BLOCKED');
});
test('unavailable independent stores, abort and source rollback fail closed',async()=>{
 const f=fixture(),signal=new AbortController();signal.abort();
 assert.equal((await f.receiver.receive(f.handoff,f.senderSignature,
  f.receipt,f.recipientSignature,signal.signal)).readiness,'BLOCKED');
 const broken=createAuditCheckpointReceiver({
  namespace:f.namespace,
  auditQuery:async()=>({rowCount:1,rows:[f.rows[0]]}),
  custodyQuery:f.custodyQuery,clock:()=>1600,
  trustRootsProvider:async()=>f.roots
 });
 assert.deepEqual((await broken.receive(f.handoff,f.senderSignature,
  f.receipt,f.recipientSignature)).findings,
  ['AUDIT_CUSTODY_SOURCE_INCONSISTENT']);
 assert.equal(f.stored.length,0);
 assert.equal((await f.observer({
  custodyQuery:async()=>{throw Error('offline');}
 }).inspect()).readiness,'BLOCKED');
 assert.equal(typeof f.receiver.publish,'undefined');
});
