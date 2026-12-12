'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO}=require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,RECEIPT,handoffBytes,receiptBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {createPendingAuditTransferRecorder,createPendingAuditTransferInspector}=
 require('../distribution/audit-transfer-pending-v6.4');
test('PostgreSQL pending intent blocks absent/overdue receipts and verifies separate custody',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg'),base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let source,pending,custody,restricted;
 await admin.connect();
 try{
  const names=['palaco_v64_audit_ci','palaco_v64_pending_ci','palaco_v64_custody_ci'];
  for(const name of names){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=name=>{const v=new URL(base);v.pathname='/'+name;return v.toString();};
  source=new Client({connectionString:url(names[0])});
  pending=new Client({connectionString:url(names[1])});
  custody=new Client({connectionString:url(names[2])});
  await Promise.all([source.connect(),pending.connect(),custody.connect()]);
  const ddl=n=>fs.readFileSync(path.join(__dirname,'../distribution/sql',n),'utf8');
  await source.query(ddl('proof-audit-chain-v6.2.sql'));
  await pending.query(ddl('audit-transfer-pending-v6.4.sql'));
  await custody.query(ddl('audit-checkpoint-custody-v6.3.sql'));
  const ns='palaco.v64ci';
  const receipt=await source.query(
   'SELECT * FROM palaco_proof_audit_chain.append_event($1,$2,$3,$4,$5::bigint,$6,$7)',
   [ns,'ci-reviewer','request-0001','a'.repeat(64),1000,
    'BLOCKED','PROOF_GATEWAY_BUSY']);
  const digest=receipt.rows[0].event_digest;
  const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const roots={
   senderRoot:{identityId:'audit-issuer',keyId:'issuer-key',
    enabled:true,revoked:false,
    publicKeyPem:keys[0].publicKey.export({type:'spki',format:'pem'})},
   recipientRoot:{identityId:'audit-custodian',keyId:'recipient-key',
    enabled:true,revoked:false,
    publicKeyPem:keys[1].publicKey.export({type:'spki',format:'pem'})}
  };
  const h={schemaVersion:HANDOFF,namespace:ns,sequence:1,digest,
   previousCheckpointSequence:0,previousCheckpointDigest:ZERO,
   senderId:'audit-issuer',recipientId:'audit-custodian',nonce:'nonce-0001',
   issuedAtMs:1000,expiresAtMs:5000,
   authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
  const signed=(bytes,i,id)=>({algorithm:'Ed25519',keyId:id,
   signature:sign(null,bytes,keys[i].privateKey).toString('base64')});
  const sender=signed(handoffBytes(h),0,'issuer-key');
  const r={schemaVersion:RECEIPT,namespace:ns,recipientId:h.recipientId,
   nonce:h.nonce,handoffDigest:handoffDigest(h),
   receivedAtMs:1500,acknowledgement:'ARCHIVED_NO_AUTHORITY'};
  const ack=signed(receiptBytes(r),1,'recipient-key');
  const role='palaco_v64_pending_writer';
  await pending.query("CREATE ROLE "+role+" LOGIN PASSWORD 'ci_only_v64'");
  await pending.query('REVOKE ALL ON SCHEMA palaco_audit_transfer_pending FROM PUBLIC');
  await pending.query('REVOKE ALL ON palaco_audit_transfer_pending.intents FROM PUBLIC');
  await pending.query('GRANT USAGE ON SCHEMA palaco_audit_transfer_pending TO '+role);
  await pending.query('GRANT SELECT,INSERT ON palaco_audit_transfer_pending.intents TO '+role);
  await pending.query('ALTER TABLE palaco_audit_transfer_pending.intents ENABLE ROW LEVEL SECURITY');
  await pending.query("CREATE POLICY pending_read ON palaco_audit_transfer_pending.intents FOR SELECT TO "+role+" USING(namespace='palaco.v64ci')");
  await pending.query("CREATE POLICY pending_insert ON palaco_audit_transfer_pending.intents FOR INSERT TO "+role+" WITH CHECK(namespace='palaco.v64ci')");
  const restrictedUrl=new URL(url(names[1]));
  restrictedUrl.username=role;restrictedUrl.password='ci_only_v64';
  restricted=new Client({connectionString:restrictedUrl.toString()});
  await restricted.connect();
  let now=1200;
  const recorder=createPendingAuditTransferRecorder({
   namespace:ns,auditQuery:q=>source.query(q),
   intentQuery:q=>restricted.query(q),trustRootsProvider:async()=>roots,
   clock:()=>now
  });
  const inspector=createPendingAuditTransferInspector({
   namespace:ns,intentQuery:q=>restricted.query(q),
   custodyQuery:q=>custody.query(q),
   trustRootsProvider:async()=>roots,
   pinnedCustodyHeadProvider:async()=>({sequence:1,digest}),
   clock:()=>now
  });
  assert.equal((await recorder.record(h,sender,2000)).readiness,
   'AUDIT_TRANSFER_PENDING_RECORDED_NON_AUTHORIZING');
  assert.deepEqual((await inspector.inspect()).findings,
   ['AUDIT_PENDING_RECEIPT_MISSING']);
  now=2001;
  assert.deepEqual((await inspector.inspect()).findings,
   ['AUDIT_PENDING_OVERDUE_RECEIPT']);
  const add=[
   'INSERT INTO palaco_audit_checkpoint_custody.receipts',
   '(namespace,sequence,digest,previous_checkpoint_sequence,',
   'previous_checkpoint_digest,nonce,handoff_digest,handoff,',
   'sender_signature,recipient_receipt,recipient_signature)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11::jsonb)'
  ].join(' ');
  await custody.query(add,[ns,1,digest,0,ZERO,h.nonce,handoffDigest(h),
   JSON.stringify(h),JSON.stringify(sender),JSON.stringify(r),JSON.stringify(ack)]);
  assert.equal((await inspector.inspect()).readiness,
   'AUDIT_TRANSFER_ALL_RECEIPTS_VERIFIED_NON_AUTHORIZING');
  assert.equal((await recorder.record(h,sender,2000)).readiness,'BLOCKED');
  for(const q of [
   'UPDATE palaco_audit_transfer_pending.intents SET sequence=2',
   'DELETE FROM palaco_audit_transfer_pending.intents',
   'TRUNCATE palaco_audit_transfer_pending.intents',
   'ALTER TABLE palaco_audit_transfer_pending.intents DISABLE TRIGGER pending_intent_change'
  ])await assert.rejects(restricted.query(q),e=>e.code==='42501');
  await assert.rejects(pending.query(
   'DELETE FROM palaco_audit_transfer_pending.intents WHERE namespace=$1',
   [ns]),e=>e.code==='23514');
  await custody.query('DROP SCHEMA palaco_audit_checkpoint_custody CASCADE');
  await custody.query(ddl('audit-checkpoint-custody-v6.3.sql'));
  assert.deepEqual((await inspector.inspect()).findings,
   ['AUDIT_PENDING_OVERDUE_RECEIPT']);
 }finally{
  if(restricted)await restricted.end().catch(()=>{});
  if(source)await source.end().catch(()=>{});
  if(pending)await pending.end().catch(()=>{});
  if(custody)await custody.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
