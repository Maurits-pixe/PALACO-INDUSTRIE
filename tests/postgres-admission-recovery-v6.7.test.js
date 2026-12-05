'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,nextDigest}=require('../distribution/pending-intent-continuity-v6.5');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {VERSION:ADMISSION,entryDigest,admissionBytes,receiptDigest}=
 require('../distribution/pending-intent-admission-v6.6');
const {VERSION,ticketDigest,createAdmissionRecoveryTicketWriter,
 createAdmissionRecoveryInspector}=
 require('../distribution/admission-recovery-v6.7');
test('PostgreSQL recovery ticket survives restart and never silently settles missing admission',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg'),base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let intentDb,ticketDb,witnessDb,restricted;
 await admin.connect();
 try{
  const names=['palaco_v67_intents_ci','palaco_v67_tickets_ci',
   'palaco_v67_witness_ci'];
  for(const name of names){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=name=>{const u=new URL(base);u.pathname='/'+name;return u.toString();};
  intentDb=new Client({connectionString:url(names[0])});
  ticketDb=new Client({connectionString:url(names[1])});
  witnessDb=new Client({connectionString:url(names[2])});
  await Promise.all([intentDb.connect(),ticketDb.connect(),witnessDb.connect()]);
  const ddl=n=>fs.readFileSync(path.join(__dirname,'../distribution/sql',n),'utf8');
  await intentDb.query(ddl('audit-transfer-pending-v6.4.sql'));
  await ticketDb.query(ddl('admission-recovery-v6.7.sql'));
  await witnessDb.query(ddl('pending-intent-admission-v6.6.sql'));
  const ns='palaco.v67ci',keys=[
   generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[0].publicKey.export({type:'spki',format:'pem'})};
  const witnessRoot={witnessId:'independent-witness',keyId:'witness-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[1].publicKey.export({type:'spki',format:'pem'})};
  const h={schemaVersion:HANDOFF,namespace:ns,sequence:1,
   digest:'a'.repeat(64),previousCheckpointSequence:0,
   previousCheckpointDigest:ZERO,senderId:'audit-issuer',
   recipientId:'external-custodian',nonce:'nonce-0001',
   issuedAtMs:1000,expiresAtMs:5000,
   authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
  const s={algorithm:'Ed25519',keyId:'issuer-key',
   signature:sign(null,handoffBytes(h),keys[0].privateKey).toString('base64')};
  const addIntent=[
   'INSERT INTO palaco_audit_transfer_pending.intents',
   '(namespace,sequence,digest,handoff_digest,nonce,issued_at_ms,',
   'due_at_ms,handoff,sender_signature)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb)'
  ].join(' ');
  await intentDb.query(addIntent,[ns,1,h.digest,handoffDigest(h),h.nonce,
   h.issuedAtMs,2000,JSON.stringify(h),JSON.stringify(s)]);
  const intent={namespace:ns,sequence:'1',digest:h.digest,
   handoff_digest:handoffDigest(h),nonce:h.nonce,issued_at_ms:'1000',
   due_at_ms:'2000',handoff:h,sender_signature:s};
  const ticket={schemaVersion:VERSION,namespace:ns,ordinal:1,
   intentSequence:1,intentEntryDigest:entryDigest(intent),
   expectedPriorReceiptDigest:ZERO,createdAtMs:1200};
  const writer=createAdmissionRecoveryTicketWriter({namespace:ns,
   query:q=>ticketDb.query(q)});
  assert.equal((await writer.register(ticket)).readiness,
   'RECOVERY_TICKET_DURABLE_NON_AUTHORIZING');
  const saved=ticketDigest(ticket);
  // Simulated application crash: close and reopen all process-held clients.
  await intentDb.end();await ticketDb.end();await witnessDb.end();
  intentDb=new Client({connectionString:url(names[0])});
  ticketDb=new Client({connectionString:url(names[1])});
  witnessDb=new Client({connectionString:url(names[2])});
  await Promise.all([intentDb.connect(),ticketDb.connect(),witnessDb.connect()]);
  let pinnedReceipt={ordinal:0,digest:ZERO};
  const create=()=>createAdmissionRecoveryInspector({
   namespace:ns,ticketQuery:q=>ticketDb.query(q),
   intentQuery:q=>intentDb.query(q),
   admissionQuery:q=>witnessDb.query(q),
   pinnedTicketProvider:async()=>({ordinal:1,digest:saved}),
   pinnedAdmissionProvider:async()=>pinnedReceipt,
   senderRootProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot
  });
  const missing=await create().inspect();
  assert.equal(missing.status,'AWAITING_EXTERNAL_WITNESS');
  assert.equal(missing.unresolved,1);
  assert.equal(missing.mayReconcile,false);
  await assert.rejects(ticketDb.query(
   'DELETE FROM palaco_admission_recovery.tickets'),e=>e.code==='23514');
  await assert.rejects(ticketDb.query(
   'UPDATE palaco_admission_recovery.tickets SET ordinal=2'),e=>e.code==='23514');
  await assert.rejects(ticketDb.query(
   'TRUNCATE palaco_admission_recovery.tickets'),e=>e.code==='23514');
  assert.equal((await writer.register(ticket)).readiness,'BLOCKED');
  const chain=nextDigest(ZERO,intent);
  const admission={schemaVersion:ADMISSION,namespace:ns,ordinal:1,
   intentSequence:1,intentEntryDigest:entryDigest(intent),
   intentChainDigest:chain,previousReceiptDigest:ZERO,
   witnessId:'independent-witness',observedAtMs:1500,
   authorization:'DENY',go13:'HOLD',
   purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
  const signature=sign(null,admissionBytes(admission),keys[1].privateKey)
   .toString('base64');
  const hash=receiptDigest(admission,'witness-key',signature);
  const addReceipt=[
   'INSERT INTO palaco_pending_intent_admission.receipts',
   '(namespace,ordinal,intent_sequence,intent_entry_digest,',
   'intent_chain_digest,previous_receipt_digest,witness_id,key_id,',
   'observed_at_ms,signature,receipt_digest)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)'
  ].join(' ');
  await witnessDb.query(addReceipt,[ns,1,1,admission.intentEntryDigest,
   chain,ZERO,admission.witnessId,'witness-key',1500,signature,hash]);
  pinnedReceipt={ordinal:1,digest:hash};
  const held=await create().inspect();
  assert.equal(held.status,'WITNESSED_PENDING_HUMAN_REVIEW');
  assert.equal(held.readiness,'RECOVERY_EVIDENCE_INSPECTED_NON_AUTHORIZING');
  assert.equal(held.mayRestore,false);assert.equal(held.mayPublish,false);
  // One-sided privileged witness restore cannot silently mark complete.
  await witnessDb.query('DROP SCHEMA palaco_pending_intent_admission CASCADE');
  await witnessDb.query(ddl('pending-intent-admission-v6.6.sql'));
  assert.equal((await create().inspect()).readiness,'BLOCKED');
  // One-sided privileged ticket restore with existing receipt is denied.
  await ticketDb.query('DROP SCHEMA palaco_admission_recovery CASCADE');
  await ticketDb.query(ddl('admission-recovery-v6.7.sql'));
  assert.equal((await create().inspect()).readiness,'BLOCKED');
 }finally{
  if(restricted)await restricted.end().catch(()=>{});
  if(intentDb)await intentDb.end().catch(()=>{});
  if(ticketDb)await ticketDb.end().catch(()=>{});
  if(witnessDb)await witnessDb.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
