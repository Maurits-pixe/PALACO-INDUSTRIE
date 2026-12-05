'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,nextDigest}=require('../distribution/pending-intent-continuity-v6.5');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {VERSION:ADMISSION,entryDigest,admissionBytes,receiptDigest}=
 require('../distribution/pending-intent-admission-v6.6');
const {VERSION:RECOVERY,ticketDigest}=
 require('../distribution/admission-recovery-v6.7');
const {createTransactionalAdmissionOutboxWriter,
 createTransactionalOutboxInspector}=
 require('../distribution/transactional-admission-outbox-v6.8');
test('PostgreSQL atomic intent+outbox survives restart; fails closed until signed witness',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg'),base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let primary,writer,witnessDb;
 await admin.connect();
 try{
  const names=['palaco_v68_primary_ci','palaco_v68_witness_ci'];
  for(const name of names){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=n=>{const u=new URL(base);u.pathname='/'+n;return u.toString();};
  const ddl=n=>fs.readFileSync(path.join(__dirname,
   '../distribution/sql',n),'utf8');
  primary=new Client({connectionString:url(names[0])});
  witnessDb=new Client({connectionString:url(names[1])});
  await Promise.all([primary.connect(),witnessDb.connect()]);
  await primary.query(ddl('audit-transfer-pending-v6.4.sql'));
  await primary.query(ddl('admission-outbox-v6.8.sql'));
  await witnessDb.query(ddl('pending-intent-admission-v6.6.sql'));
  const ns='palaco.v68ci';
  const sender=generateKeyPairSync('ed25519');
  const verifierKey=generateKeyPairSync('ed25519');
  const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
   enabled:true,revoked:false,
   publicKeyPem:sender.publicKey.export({type:'spki',format:'pem'})};
  const witnessRoot={witnessId:'external-witness',keyId:'witness-key',
   enabled:true,revoked:false,
   publicKeyPem:verifierKey.publicKey.export({type:'spki',format:'pem'})};
  const h={schemaVersion:HANDOFF,namespace:ns,sequence:1,
   digest:'a'.repeat(64),previousCheckpointSequence:0,
   previousCheckpointDigest:ZERO,senderId:'audit-issuer',
   recipientId:'custodian-1',nonce:'nonce-0001',issuedAtMs:1000,
   expiresAtMs:5000,authorization:'DENY',go13:'HOLD',
   purpose:'AUDIT_CHECKPOINT_ONLY'};
  const sig={algorithm:'Ed25519',keyId:'issuer-key',
   signature:sign(null,handoffBytes(h),sender.privateKey).toString('base64')};
  const intent={namespace:ns,sequence:1,digest:h.digest,
   handoffDigest:handoffDigest(h),nonce:h.nonce,issuedAtMs:1000,
   dueAtMs:2000,handoff:h,senderSignature:sig};
  const dbRow={namespace:ns,sequence:'1',digest:h.digest,
   handoff_digest:intent.handoffDigest,nonce:h.nonce,
   issued_at_ms:'1000',due_at_ms:'2000',handoff:h,sender_signature:sig};
  const ticket={schemaVersion:RECOVERY,namespace:ns,ordinal:1,
   intentSequence:1,intentEntryDigest:entryDigest(dbRow),
   expectedPriorReceiptDigest:ZERO,createdAtMs:1200};
  const expectedHash=ticketDigest(ticket);
  // Writer role gets no direct table read/write and cannot bypass outbox.
  const role='palaco_v68_outbox_writer';
  await primary.query("CREATE ROLE "+role+" LOGIN PASSWORD 'ci_only_v68'");
  for(const schema of ['palaco_admission_outbox','palaco_audit_transfer_pending']){
   await primary.query('REVOKE ALL ON SCHEMA '+schema+' FROM PUBLIC');
  }
  await primary.query(
   'REVOKE ALL ON palaco_admission_outbox.events FROM PUBLIC');
  await primary.query(
   'REVOKE ALL ON palaco_audit_transfer_pending.intents FROM PUBLIC');
  await primary.query(
   'GRANT USAGE ON SCHEMA palaco_admission_outbox TO '+role);
  await primary.query(
   'GRANT EXECUTE ON FUNCTION palaco_admission_outbox.admit_intent('+
   'text,bigint,text,text,text,bigint,bigint,jsonb,jsonb,'+
   'bigint,text,text,text,bigint) TO '+role);
  const restricted=new URL(url(names[0]));
  restricted.username=role;restricted.password='ci_only_v68';
  writer=new Client({connectionString:restricted.toString()});
  await writer.connect();
  const outboxWriter=createTransactionalAdmissionOutboxWriter({
   namespace:ns,atomicQuery:q=>writer.query(q),
   senderRootProvider:async()=>({senderRoot})
  });
  // Force failure on outbox second INSERT, asserting intent is rolled back.
  assert.equal((await outboxWriter.admit(intent,{
   ordinal:2,expectedPriorReceiptDigest:ZERO,createdAtMs:1200
  })).readiness,'BLOCKED');
  for(const table of [
   'palaco_audit_transfer_pending.intents',
   'palaco_admission_outbox.events'
  ]){
   const count=await primary.query('SELECT count(*)::int AS n FROM '+table);
   assert.equal(count.rows[0].n,0);
  }
  const committed=await outboxWriter.admit(intent,{
   ordinal:1,expectedPriorReceiptDigest:ZERO,createdAtMs:1200
  });
  assert.equal(committed.readiness,'OUTBOX_INTENT_ATOMICALLY_RECORDED_NON_AUTHORIZING');
  assert.equal(committed.ticketDigest,expectedHash);
  assert.equal((await outboxWriter.admit(intent,{
   ordinal:1,expectedPriorReceiptDigest:ZERO,createdAtMs:1200
  })).readiness,'BLOCKED');
  await assert.rejects(writer.query(
   'INSERT INTO palaco_audit_transfer_pending.intents SELECT * FROM palaco_audit_transfer_pending.intents'),
   e=>e.code==='42501');
  await assert.rejects(writer.query(
   'DELETE FROM palaco_admission_outbox.events'),e=>e.code==='42501');
  await assert.rejects(primary.query(
   'DELETE FROM palaco_admission_outbox.events'),e=>e.code==='23514');
  // Crash: close all clients and reopen; no hidden settled state survives.
  await writer.end();writer=null;
  await primary.end();await witnessDb.end();
  primary=new Client({connectionString:url(names[0])});
  witnessDb=new Client({connectionString:url(names[1])});
  await Promise.all([primary.connect(),witnessDb.connect()]);
  let pin={ordinal:0,digest:ZERO};
  const inspect=()=>createTransactionalOutboxInspector({
   namespace:ns,outboxQuery:q=>primary.query(q),
   intentQuery:q=>primary.query(q), // distinct adapters; same DB transaction
   admissionQuery:q=>witnessDb.query(q),
   pinnedTicketProvider:async()=>({ordinal:1,digest:expectedHash}),
   pinnedAdmissionProvider:async()=>pin,
   senderRootProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot
  });
  const awaiting=await inspect().inspect();
  assert.equal(awaiting.status,'AWAITING_EXTERNAL_WITNESS');
  assert.equal(awaiting.unresolved,1);assert.equal(awaiting.mayPublish,false);
  const chain=nextDigest(ZERO,dbRow);
  const a={schemaVersion:ADMISSION,namespace:ns,ordinal:1,
   intentSequence:1,intentEntryDigest:entryDigest(dbRow),
   intentChainDigest:chain,previousReceiptDigest:ZERO,
   witnessId:'external-witness',observedAtMs:1500,
   authorization:'DENY',go13:'HOLD',
   purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
  const signed=sign(null,admissionBytes(a),verifierKey.privateKey).toString('base64');
  const receiptHash=receiptDigest(a,'witness-key',signed);
  await witnessDb.query(
   'INSERT INTO palaco_pending_intent_admission.receipts('+
   'namespace,ordinal,intent_sequence,intent_entry_digest,'+
   'intent_chain_digest,previous_receipt_digest,witness_id,key_id,'+
   'observed_at_ms,signature,receipt_digest) '+
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)',
   [ns,1,1,a.intentEntryDigest,chain,ZERO,a.witnessId,
    'witness-key',1500,signed,receiptHash]);
  pin={ordinal:1,digest:receiptHash};
  const reviewed=await inspect().inspect();
  assert.equal(reviewed.status,'WITNESSED_PENDING_HUMAN_REVIEW');
  assert.equal(reviewed.mayReconcile,false);
  // Privileged one-sided outbox deletion cannot masquerade as completion.
  await primary.query('DROP SCHEMA palaco_admission_outbox CASCADE');
  await primary.query(ddl('admission-outbox-v6.8.sql'));
  assert.equal((await inspect().inspect()).readiness,'BLOCKED');
 }finally{
  if(writer)await writer.end().catch(()=>{});
  if(primary)await primary.end().catch(()=>{});
  if(witnessDb)await witnessDb.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
