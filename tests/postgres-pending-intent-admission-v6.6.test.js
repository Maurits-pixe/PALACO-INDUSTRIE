'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,nextDigest}=require('../distribution/pending-intent-continuity-v6.5');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {VERSION,entryDigest,admissionBytes,receiptDigest,
 createPendingAdmissionReceiptWriter,createPendingAdmissionContinuityVerifier}=
 require('../distribution/pending-intent-admission-v6.6');
test('PostgreSQL independent per-intent admissions detect omission, replay, and privileged rollback',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg');
 const base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let intentDb,witnessDb,writer;
 await admin.connect();
 try{
  const names=['palaco_v66_intents_ci','palaco_v66_admissions_ci'];
  for(const name of names){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=n=>{const u=new URL(base);u.pathname='/'+n;return u.toString();};
  intentDb=new Client({connectionString:url(names[0])});
  witnessDb=new Client({connectionString:url(names[1])});
  await Promise.all([intentDb.connect(),witnessDb.connect()]);
  const ddl=n=>fs.readFileSync(path.join(__dirname,'../distribution/sql',n),'utf8');
  await intentDb.query(ddl('audit-transfer-pending-v6.4.sql'));
  await witnessDb.query(ddl('pending-intent-admission-v6.6.sql'));
  const namespace='palaco.v66ci';
  const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[0].publicKey.export({type:'spki',format:'pem'})};
  const witnessRoot={witnessId:'independent-witness',keyId:'witness-key',
   enabled:true,revoked:false,
   publicKeyPem:keys[1].publicKey.export({type:'spki',format:'pem'})};
  const add=[
   'INSERT INTO palaco_audit_transfer_pending.intents',
   '(namespace,sequence,digest,handoff_digest,nonce,issued_at_ms,',
   'due_at_ms,handoff,sender_signature)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb)'
  ].join(' ');
  const rows=[],admissions=[];
  let predecessor=ZERO,previousReceipt=ZERO;
  for(let i=0;i<2;i++){
   const h={schemaVersion:HANDOFF,namespace,sequence:i+1,
    digest:(i+1).toString(16).repeat(64),
    previousCheckpointSequence:i,
    previousCheckpointDigest:i?'1'.repeat(64):ZERO,
    senderId:'audit-issuer',recipientId:'external-custodian',
    nonce:'nonce-000'+i,issuedAtMs:1000+i*100,
    expiresAtMs:5000+i*100,
    authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
   const senderSig={algorithm:'Ed25519',keyId:'issuer-key',
    signature:sign(null,handoffBytes(h),keys[0].privateKey).toString('base64')};
   await intentDb.query(add,[namespace,i+1,h.digest,handoffDigest(h),
    h.nonce,h.issuedAtMs,2000+i*100,JSON.stringify(h),
    JSON.stringify(senderSig)]);
   const row={namespace,sequence:String(i+1),digest:h.digest,
    handoff_digest:handoffDigest(h),nonce:h.nonce,
    issued_at_ms:String(h.issuedAtMs),
    due_at_ms:String(2000+i*100),handoff:h,sender_signature:senderSig};
   rows.push(row);
   const next=nextDigest(predecessor,row);
   const a={schemaVersion:VERSION,namespace,ordinal:i+1,
    intentSequence:i+1,intentEntryDigest:entryDigest(row),
    intentChainDigest:next,previousReceiptDigest:previousReceipt,
    witnessId:'independent-witness',observedAtMs:1500+i*100,
    authorization:'DENY',go13:'HOLD',
    purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
   const signature=sign(null,admissionBytes(a),keys[1].privateKey)
    .toString('base64');
   admissions.push({a,signature,receiptDigest:receiptDigest(a,'witness-key',signature)});
   predecessor=next;previousReceipt=admissions[i].receiptDigest;
  }
  const role='palaco_v66_admission_writer';
  await witnessDb.query("CREATE ROLE "+role+" LOGIN PASSWORD 'ci_only_v66'");
  await witnessDb.query('REVOKE ALL ON SCHEMA palaco_pending_intent_admission FROM PUBLIC');
  await witnessDb.query('REVOKE ALL ON palaco_pending_intent_admission.receipts FROM PUBLIC');
  await witnessDb.query('GRANT USAGE ON SCHEMA palaco_pending_intent_admission TO '+role);
  await witnessDb.query('GRANT SELECT,INSERT ON palaco_pending_intent_admission.receipts TO '+role);
  await witnessDb.query('ALTER TABLE palaco_pending_intent_admission.receipts ENABLE ROW LEVEL SECURITY');
  await witnessDb.query("CREATE POLICY admission_read ON palaco_pending_intent_admission.receipts FOR SELECT TO "+role+" USING(namespace='palaco.v66ci')");
  await witnessDb.query("CREATE POLICY admission_write ON palaco_pending_intent_admission.receipts FOR INSERT TO "+role+" WITH CHECK(namespace='palaco.v66ci')");
  const restricted=new URL(url(names[1]));restricted.username=role;
  restricted.password='ci_only_v66';
  writer=new Client({connectionString:restricted.toString()});
  await writer.connect();
  const signer=createPendingAdmissionReceiptWriter({
   namespace,query:q=>writer.query(q),
   rootProvider:async()=>witnessRoot
  });
  assert.equal((await signer.store(admissions[1].a,'witness-key',
   admissions[1].signature)).readiness,'BLOCKED');
  assert.equal((await signer.store(admissions[0].a,'witness-key',
   'A'.repeat(86)+'==')).readiness,'BLOCKED');
  for(const item of admissions){
   assert.equal((await signer.store(item.a,'witness-key',item.signature)).readiness,
    'PENDING_ADMISSION_RECEIPT_STORED_NON_AUTHORIZING');
  }
  assert.equal((await signer.store(admissions[0].a,'witness-key',
   admissions[0].signature)).readiness,'BLOCKED');
  const verifier=createPendingAdmissionContinuityVerifier({
   namespace,intentQuery:q=>intentDb.query(q),admissionQuery:q=>writer.query(q),
   senderRootProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot,
   pinnedAdmissionProvider:async()=>({ordinal:1,digest:admissions[0].receiptDigest})
  });
  assert.equal((await verifier.inspect()).readiness,
   'ALL_PENDING_INTENTS_ADMITTED_AND_WITNESSED_NON_AUTHORIZING');
  await assert.rejects(writer.query(
   'DELETE FROM palaco_pending_intent_admission.receipts'),e=>e.code==='42501');
  await assert.rejects(writer.query(
   'UPDATE palaco_pending_intent_admission.receipts SET ordinal=4'),e=>e.code==='42501');
  await assert.rejects(writer.query(
   'TRUNCATE palaco_pending_intent_admission.receipts'),e=>e.code==='42501');
  await assert.rejects(witnessDb.query(
   'DELETE FROM palaco_pending_intent_admission.receipts'),e=>e.code==='23514');
  // Erase newest intent with privileged schema reconstruction, witness stays.
  await intentDb.query('DROP SCHEMA palaco_audit_transfer_pending CASCADE');
  await intentDb.query(ddl('audit-transfer-pending-v6.4.sql'));
  const first=rows[0];
  await intentDb.query(add,[namespace,1,first.digest,first.handoff_digest,
   first.nonce,1000,2000,JSON.stringify(first.handoff),
   JSON.stringify(first.sender_signature)]);
  assert.deepEqual((await verifier.inspect()).findings,
   ['PENDING_ADMISSION_MISSING_OR_EXTRA_RECEIPT']);
  // Erase the independent admission archive: a surviving source is not enough.
  await writer.end();writer=null;
  await witnessDb.query('DROP SCHEMA palaco_pending_intent_admission CASCADE');
  await witnessDb.query(ddl('pending-intent-admission-v6.6.sql'));
  const missing=createPendingAdmissionContinuityVerifier({
   namespace,intentQuery:q=>intentDb.query(q),
   admissionQuery:q=>witnessDb.query(q),
   senderRootProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot,
   pinnedAdmissionProvider:async()=>({ordinal:1,digest:admissions[0].receiptDigest})
  });
  assert.equal((await missing.inspect()).readiness,'BLOCKED');
 }finally{
  if(writer)await writer.end().catch(()=>{});
  if(intentDb)await intentDb.end().catch(()=>{});
  if(witnessDb)await witnessDb.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
