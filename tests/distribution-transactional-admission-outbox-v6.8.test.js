'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {ZERO,nextDigest}=require('../distribution/pending-intent-continuity-v6.5');
const {VERSION:ADMISSION,entryDigest,admissionBytes,receiptDigest}=
 require('../distribution/pending-intent-admission-v6.6');
const {VERSION:RECOVERY,ticketDigest}=
 require('../distribution/admission-recovery-v6.7');
const {ATOMIC,SELECT,createTransactionalAdmissionOutboxWriter,
 createTransactionalOutboxInspector}=
 require('../distribution/transactional-admission-outbox-v6.8');
function fixture(){
 const namespace='palaco.v68ci',sender=generateKeyPairSync('ed25519');
 const witness=generateKeyPairSync('ed25519');
 const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
  enabled:true,revoked:false,publicKeyPem:sender.publicKey.export({
   type:'spki',format:'pem'})};
 const witnessRoot={witnessId:'external-witness',keyId:'witness-key',
  enabled:true,revoked:false,publicKeyPem:witness.publicKey.export({
   type:'spki',format:'pem'})};
 const h={schemaVersion:HANDOFF,namespace,sequence:1,digest:'a'.repeat(64),
  previousCheckpointSequence:0,previousCheckpointDigest:ZERO,
  senderId:'audit-issuer',recipientId:'custodian-1',nonce:'nonce-0001',
  issuedAtMs:1000,expiresAtMs:5000,
  authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
 const senderSignature={algorithm:'Ed25519',keyId:'issuer-key',
  signature:sign(null,handoffBytes(h),sender.privateKey).toString('base64')};
 const intent={namespace,sequence:1,digest:h.digest,handoffDigest:handoffDigest(h),
  nonce:h.nonce,issuedAtMs:1000,dueAtMs:2000,handoff:h,
  senderSignature};
 const row={namespace,sequence:'1',digest:h.digest,handoff_digest:intent.handoffDigest,
  nonce:h.nonce,issued_at_ms:'1000',due_at_ms:'2000',handoff:h,
  sender_signature:senderSignature};
 const entry=entryDigest(row);
 const ticket={schemaVersion:RECOVERY,namespace,ordinal:1,intentSequence:1,
  intentEntryDigest:entry,expectedPriorReceiptDigest:ZERO,createdAtMs:1200};
 const ticketHash=ticketDigest(ticket);
 const outboxRow={namespace,ordinal:'1',intent_sequence:'1',
  intent_entry_digest:entry,ticket_digest:ticketHash,
  expected_prior_receipt_digest:ZERO,created_at_ms:'1200'};
 const a={schemaVersion:ADMISSION,namespace,ordinal:1,intentSequence:1,
  intentEntryDigest:entry,intentChainDigest:nextDigest(ZERO,row),
  previousReceiptDigest:ZERO,witnessId:'external-witness',
  observedAtMs:1500,authorization:'DENY',go13:'HOLD',
  purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
 const sig=sign(null,admissionBytes(a),witness.privateKey).toString('base64');
 const signedRow={namespace,ordinal:'1',intent_sequence:'1',
  intent_entry_digest:entry,intent_chain_digest:a.intentChainDigest,
  previous_receipt_digest:ZERO,witness_id:a.witnessId,key_id:'witness-key',
  observed_at_ms:'1500',signature:sig,
  receipt_digest:receiptDigest(a,'witness-key',sig)};
 let admissionRows=[];
 const inspect=(opts={})=>createTransactionalOutboxInspector({
  namespace,outboxQuery:async()=>({rowCount:1,rows:[outboxRow]}),
  intentQuery:async()=>({rowCount:1,rows:[row]}),
  admissionQuery:async()=>({rowCount:admissionRows.length,rows:admissionRows}),
  pinnedTicketProvider:async()=>({ordinal:1,digest:ticketHash}),
  pinnedAdmissionProvider:async()=>admissionRows.length?
   {ordinal:1,digest:signedRow.receipt_digest}:{ordinal:0,digest:ZERO},
  senderRootProvider:async()=>({senderRoot}),
  witnessRootProvider:async()=>witnessRoot,...opts
 });
 return {namespace,intent,row,outboxRow,ticketHash,signedRow,senderRoot,
  witnessRoot,inspect,admit:()=>{admissionRows=[signedRow];}};
}
test('validated issuer submits one atomic call; no write or release capability',async()=>{
 const f=fixture(),queries=[];
 const writer=createTransactionalAdmissionOutboxWriter({
  namespace:f.namespace,senderRootProvider:async()=>({senderRoot:f.senderRoot}),
  atomicQuery:async q=>{queries.push(q);return {rowCount:1,rows:[
   {out_ordinal:'1',out_ticket_digest:f.ticketHash}]};}
 });
 const result=await writer.admit(f.intent,{ordinal:1,
  expectedPriorReceiptDigest:ZERO,createdAtMs:1200});
 assert.equal(result.readiness,'OUTBOX_INTENT_ATOMICALLY_RECORDED_NON_AUTHORIZING');
 assert.equal(queries.length,1);
 assert.equal(queries[0].text,ATOMIC);
 assert.equal(queries[0].values.length,14);
 assert.equal(result.authorization,'DENY');assert.equal(result.go13,'HOLD');
 assert.equal(result.mayPublish,false);assert.equal(typeof writer.send,'undefined');
});
test('missing witness after process interruption stays unresolved DENY/HOLD',async()=>{
 const f=fixture(),r=await f.inspect().inspect();
 assert.equal(r.readiness,'OUTBOX_RECOVERY_INSPECTED_NON_AUTHORIZING');
 assert.equal(r.status,'AWAITING_EXTERNAL_WITNESS');assert.equal(r.unresolved,1);
 assert.equal(r.mayReconcile,false);
});
test('complete independently signed receipt requires explicit human review',async()=>{
 const f=fixture();f.admit();const r=await f.inspect().inspect();
 assert.equal(r.status,'WITNESSED_PENDING_HUMAN_REVIEW');
 assert.equal(r.externalReceipts,1);assert.equal(r.unresolved,0);
 assert.equal(r.mayAdvance,false);assert.equal(r.mayPublish,false);
});
test('bad handoff, forged signer, invalid request or aborted writer never calls DB',async()=>{
 const f=fixture(),queries=[];
 const writer=createTransactionalAdmissionOutboxWriter({
  namespace:f.namespace,atomicQuery:async q=>{queries.push(q);throw Error('unexpected');},
  senderRootProvider:async()=>({senderRoot:f.senderRoot})
 });
 for(const intent of [
  {...f.intent,nonce:'forged'},
  {...f.intent,senderSignature:{...f.intent.senderSignature,
   signature:'A'.repeat(86)+'=='}},
  {...f.intent,namespace:'palaco.other'}
 ])assert.equal((await writer.admit(intent,{ordinal:1,
  expectedPriorReceiptDigest:ZERO,createdAtMs:1200})).readiness,'BLOCKED');
 assert.equal(queries.length,0);
 const abort=new AbortController();abort.abort();
 assert.equal((await writer.admit(f.intent,{ordinal:1,
  expectedPriorReceiptDigest:ZERO,createdAtMs:1200},abort.signal)).readiness,'BLOCKED');
});
test('missing outbox, mismatched entry or independent receipt pin blocks',async()=>{
 const f=fixture();
 for(const mods of [
  {outboxQuery:async()=>({rowCount:0,rows:[]})},
  {outboxQuery:async()=>({rowCount:1,rows:[{
   ...f.outboxRow,ordinal:'3'}]})},
  {outboxQuery:async()=>({rowCount:1,rows:[{
   ...f.outboxRow,intent_entry_digest:'f'.repeat(64)}]})},
  {pinnedTicketProvider:async()=>({ordinal:1,digest:'f'.repeat(64)})},
  {outboxQuery:async()=>{throw Error('offline');}}
 ])assert.equal((await f.inspect(mods).inspect()).readiness,'BLOCKED');
});
test('revocation, forged receipt and split pin cannot auto-settle',async()=>{
 const f=fixture();f.admit();
 for(const mods of [
  {witnessRootProvider:async()=>({...f.witnessRoot,revoked:true})},
  {senderRootProvider:async()=>({senderRoot:{...f.senderRoot,revoked:true}})},
  {pinnedAdmissionProvider:async()=>({ordinal:1,digest:'f'.repeat(64)})},
  {admissionQuery:async()=>({rowCount:1,rows:[{
   ...f.signedRow,signature:'A'.repeat(86)+'==' }]})}
 ])assert.equal((await f.inspect(mods).inspect()).readiness,'BLOCKED');
});

test('v6.9 ambiguous commit error never claims rollback or retries',async()=>{
 const f=fixture();let calls=0;
 const writer=createTransactionalAdmissionOutboxWriter({
  namespace:f.namespace,senderRootProvider:async()=>({senderRoot:f.senderRoot}),
  atomicQuery:async()=>{calls++;throw Error('connection lost after possible commit');}
 });
 const r=await writer.admit(f.intent,{ordinal:1,
  expectedPriorReceiptDigest:ZERO,createdAtMs:1200});
 assert.equal(r.readiness,'BLOCKED');
 assert.ok(r.findings.includes('OUTBOX_COMMIT_UNCONFIRMED'));
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');
 assert.equal(calls,1);
});
