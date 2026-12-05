'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {HANDOFF,handoffBytes,handoffDigest}=require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {nextDigest,ZERO}=require('../distribution/pending-intent-continuity-v6.5');
const {VERSION:ADMISSION,entryDigest,admissionBytes,receiptDigest}=
 require('../distribution/pending-intent-admission-v6.6');
const {VERSION,ticketDigest,createAdmissionRecoveryTicketWriter,
 createAdmissionRecoveryInspector}=require('../distribution/admission-recovery-v6.7');
function fixture(){
 const namespace='palaco.v67ci';
 const sender=generateKeyPairSync('ed25519'),witness=generateKeyPairSync('ed25519');
 const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',enabled:true,
  revoked:false,publicKeyPem:sender.publicKey.export({type:'spki',format:'pem'})};
 const witnessRoot={witnessId:'independent-witness',keyId:'witness-key',enabled:true,
  revoked:false,publicKeyPem:witness.publicKey.export({type:'spki',format:'pem'})};
 const intents=[],tickets=[],admissions=[];
 let prevChain=ZERO,prevReceipt=ZERO;
 for(let i=0;i<2;i++){
  const h={schemaVersion:HANDOFF,namespace,sequence:i+1,
   digest:(i+1).toString(16).repeat(64),
   previousCheckpointSequence:i,
   previousCheckpointDigest:i?'1'.repeat(64):ZERO,
   senderId:'audit-issuer',recipientId:'external-custodian',
   nonce:'nonce-000'+i,issuedAtMs:1000+i*100,expiresAtMs:5000+i*100,
   authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
  const signature={algorithm:'Ed25519',keyId:'issuer-key',
   signature:sign(null,handoffBytes(h),sender.privateKey).toString('base64')};
  const intent={namespace,sequence:String(i+1),digest:h.digest,
   handoff_digest:handoffDigest(h),nonce:h.nonce,
   issued_at_ms:String(h.issuedAtMs),due_at_ms:String(2000+i*100),
   handoff:h,sender_signature:signature};
  intents.push(intent);
  const t={schemaVersion:VERSION,namespace,ordinal:i+1,
   intentSequence:i+1,intentEntryDigest:entryDigest(intent),
   expectedPriorReceiptDigest:prevReceipt,createdAtMs:1300+i*100};
  tickets.push({namespace,ordinal:String(t.ordinal),
   intent_sequence:String(t.intentSequence),
   intent_entry_digest:t.intentEntryDigest,
   expected_prior_receipt_digest:prevReceipt,
   ticket_digest:ticketDigest(t),created_at_ms:String(t.createdAtMs),
   statement:t});
  const chain=nextDigest(prevChain,intent);
  const a={schemaVersion:ADMISSION,namespace,ordinal:i+1,
   intentSequence:i+1,intentEntryDigest:entryDigest(intent),
   intentChainDigest:chain,previousReceiptDigest:prevReceipt,
   witnessId:'independent-witness',observedAtMs:1500+i*100,
   authorization:'DENY',go13:'HOLD',
   purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
  const signed=sign(null,admissionBytes(a),witness.privateKey).toString('base64');
  const hash=receiptDigest(a,'witness-key',signed);
  admissions.push({namespace,ordinal:String(i+1),intent_sequence:String(i+1),
   intent_entry_digest:a.intentEntryDigest,intent_chain_digest:chain,
   previous_receipt_digest:prevReceipt,witness_id:a.witnessId,key_id:'witness-key',
   observed_at_ms:String(a.observedAtMs),signature:signed,receipt_digest:hash});
  prevChain=chain;prevReceipt=hash;
 }
 const inspect=(present=admissions,mods={})=>createAdmissionRecoveryInspector({
  namespace,ticketQuery:async()=>({rowCount:tickets.length,rows:tickets}),
  intentQuery:async()=>({rowCount:intents.length,rows:intents}),
  admissionQuery:async()=>({rowCount:present.length,rows:present}),
  pinnedTicketProvider:async()=>({ordinal:1,digest:tickets[0].ticket_digest}),
  pinnedAdmissionProvider:async()=>({ordinal:present.length?1:0,
   digest:present.length?admissions[0].receipt_digest:ZERO}),
  senderRootProvider:async()=>({senderRoot}),
  witnessRootProvider:async()=>witnessRoot,...mods
 });
 return {namespace,tickets,intents,admissions,inspect,witnessRoot,senderRoot};
}
test('crash before first witness receipt remains an explicit unresolved HOLD',async()=>{
 const f=fixture(),out=await f.inspect([],{
  ticketQuery:async()=>({rowCount:1,rows:f.tickets.slice(0,1)}),
  intentQuery:async()=>({rowCount:1,rows:f.intents.slice(0,1)})
 }).inspect();
 assert.equal(out.readiness,'RECOVERY_EVIDENCE_INSPECTED_NON_AUTHORIZING');
 assert.equal(out.status,'AWAITING_EXTERNAL_WITNESS');
 assert.equal(out.unresolved,1);
 assert.deepEqual(out.findings,['RECOVERY_EXTERNAL_ADMISSION_MISSING']);
 assert.equal(out.authorization,'DENY');assert.equal(out.go13,'HOLD');
 assert.equal(out.mayReconcile,false);
});
test('one committed receipt then interruption keeps remainder unresolved',async()=>{
 const f=fixture(),out=await f.inspect(f.admissions.slice(0,1)).inspect();
 assert.equal(out.status,'AWAITING_EXTERNAL_WITNESS');
 assert.equal(out.admissions,1);assert.equal(out.unresolved,1);
});
test('both authentic receipts after restart require human review, never authorization',async()=>{
 const f=fixture(),out=await f.inspect().inspect();
 assert.equal(out.status,'WITNESSED_PENDING_HUMAN_REVIEW');
 assert.equal(out.unresolved,0);assert.equal(out.mayPublish,false);
});
test('missing ticket, changed intent, malformed signing and conflicting hash deny',async()=>{
 const f=fixture();
 for(const options of [
  {ticketQuery:async()=>({rowCount:1,rows:f.tickets.slice(0,1)})},
  {intentQuery:async()=>({rowCount:1,rows:f.intents.slice(0,1)})},
  {ticketQuery:async()=>({rowCount:2,rows:[
   f.tickets[0],{...f.tickets[1],intent_entry_digest:'f'.repeat(64)}]})},
  {admissionQuery:async()=>({rowCount:2,rows:[
   f.admissions[0],{...f.admissions[1],signature:'A'.repeat(86)+'=='}]})}
 ])assert.equal((await f.inspect(f.admissions,options).inspect()).readiness,'BLOCKED');
});
test('revocation, missing pin, offline source and abort deny',async()=>{
 const f=fixture();
 for(const options of [
  {witnessRootProvider:async()=>({...f.witnessRoot,revoked:true})},
  {senderRootProvider:async()=>({senderRoot:{...f.senderRoot,revoked:true}})},
  {pinnedTicketProvider:async()=>({ordinal:1,digest:'f'.repeat(64)})},
  {admissionQuery:async()=>{throw Error('offline');}}
 ])assert.equal((await f.inspect(f.admissions,options).inspect()).readiness,'BLOCKED');
 const ctrl=new AbortController();ctrl.abort();
 assert.equal((await f.inspect().inspect(ctrl.signal)).readiness,'BLOCKED');
});
test('durable ticket writer refuses replay, forgery and missing confirmation',async()=>{
 const f=fixture(),calls=[];
 const writer=createAdmissionRecoveryTicketWriter({namespace:f.namespace,
  query:async request=>{
   calls.push(request);return {rowCount:1,rows:[{
    ordinal:'1',ticket_digest:f.tickets[0].ticket_digest
   }]};
  }});
 assert.equal((await writer.register(f.tickets[0].statement)).readiness,
  'RECOVERY_TICKET_DURABLE_NON_AUTHORIZING');
 assert.equal(calls.length,1);
 assert.equal((await writer.register({...f.tickets[0].statement,
  intentEntryDigest:'X'})).readiness,'BLOCKED');
 assert.equal(calls.length,1);
 const failed=createAdmissionRecoveryTicketWriter({namespace:f.namespace,
  query:async()=>{throw Error('DB unavailable');}});
 assert.equal((await failed.register(f.tickets[0].statement)).readiness,'BLOCKED');
 assert.equal(typeof writer.repair,'undefined');
});
