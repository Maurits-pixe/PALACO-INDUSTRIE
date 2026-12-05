'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO}=require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,RECEIPT,handoffBytes,receiptBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {createAuditCheckpointReceiver,createAuditCustodyObserver}=
 require('../distribution/audit-checkpoint-custody-v6.3');
test('PG source-to-custodian signed checkpoint is immutable, checked and rollback-sensitive',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg');
 const base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let source,custodian,writer;
 await admin.connect();
 try{
  const sourceName='palaco_v63_source_ci',custodyName='palaco_v63_custody_ci';
  for(const name of [sourceName,custodyName]){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=name=>{const v=new URL(base);v.pathname='/'+name;return v.toString();};
  source=new Client({connectionString:url(sourceName)});
  custodian=new Client({connectionString:url(custodyName)});
  await Promise.all([source.connect(),custodian.connect()]);
  const sql=n=>fs.readFileSync(path.join(__dirname,'../distribution/sql',n),'utf8');
  await source.query(sql('proof-audit-chain-v6.2.sql'));
  await custodian.query(sql('audit-checkpoint-custody-v6.3.sql'));
  const namespace='palaco.v63ci';
  const add=[
   'SELECT * FROM palaco_proof_audit_chain.append_event(',
   '$1,$2,$3,$4,$5::bigint,$6,$7)'
  ].join('\n');
  await source.query(add,[namespace,'restricted-reviewer','request-0001',
   'a'.repeat(64),1000,'BLOCKED','PROOF_GATEWAY_BUSY']);
  const final=await source.query(add,[namespace,'restricted-reviewer',
   'request-0002','b'.repeat(64),1001,'BLOCKED','PROOF_GATEWAY_RATE_LIMIT']);
  const finalDigest=final.rows[0].event_digest;
  const issuer=generateKeyPairSync('ed25519');
  const recipient=generateKeyPairSync('ed25519');
  const roots={
   senderRoot:{identityId:'source-issuer',keyId:'issuer-key',
    enabled:true,revoked:false,
    publicKeyPem:issuer.publicKey.export({type:'spki',format:'pem'})},
   recipientRoot:{identityId:'external-custodian',keyId:'custodian-key',
    enabled:true,revoked:false,
    publicKeyPem:recipient.publicKey.export({type:'spki',format:'pem'})}
  };
  const h={schemaVersion:HANDOFF,namespace,sequence:2,digest:finalDigest,
   previousCheckpointSequence:0,previousCheckpointDigest:ZERO,
   senderId:'source-issuer',recipientId:'external-custodian',
   nonce:'checkpoint-2',issuedAtMs:1000,expiresAtMs:5000,
   authorization:'DENY',go13:'HOLD',purpose:'AUDIT_CHECKPOINT_ONLY'};
  const r={schemaVersion:RECEIPT,namespace,recipientId:'external-custodian',
   nonce:h.nonce,handoffDigest:handoffDigest(h),
   receivedAtMs:1500,acknowledgement:'ARCHIVED_NO_AUTHORITY'};
  const signature=(bytes,key,id)=>({algorithm:'Ed25519',keyId:id,
   signature:sign(null,bytes,key.privateKey).toString('base64')});
  const senderSig=signature(handoffBytes(h),issuer,'issuer-key');
  const recipientSig=signature(receiptBytes(r),recipient,'custodian-key');
  const role='palaco_v63_custody_writer';
  await custodian.query("CREATE ROLE "+role+" LOGIN PASSWORD 'ci_only_v63'");
  await custodian.query('REVOKE ALL ON SCHEMA palaco_audit_checkpoint_custody FROM PUBLIC');
  await custodian.query('REVOKE ALL ON palaco_audit_checkpoint_custody.receipts FROM PUBLIC');
  await custodian.query('GRANT USAGE ON SCHEMA palaco_audit_checkpoint_custody TO '+role);
  await custodian.query('GRANT SELECT,INSERT ON palaco_audit_checkpoint_custody.receipts TO '+role);
  await custodian.query('ALTER TABLE palaco_audit_checkpoint_custody.receipts ENABLE ROW LEVEL SECURITY');
  await custodian.query("CREATE POLICY custody_read ON palaco_audit_checkpoint_custody.receipts FOR SELECT TO "+role+" USING(namespace='palaco.v63ci')");
  await custodian.query("CREATE POLICY custody_insert ON palaco_audit_checkpoint_custody.receipts FOR INSERT TO "+role+" WITH CHECK(namespace='palaco.v63ci')");
  const restricted=new URL(url(custodyName));
  restricted.username=role;restricted.password='ci_only_v63';
  writer=new Client({connectionString:restricted.toString()});
  await writer.connect();
  const receiver=createAuditCheckpointReceiver({
   namespace,auditQuery:q=>source.query(q),
   custodyQuery:q=>writer.query(q),
   trustRootsProvider:async()=>roots,clock:()=>1600
  });
  const observer=createAuditCustodyObserver({
   namespace,custodyQuery:q=>writer.query(q),
   trustRootsProvider:async()=>roots,
   pinnedHeadProvider:async()=>({sequence:2,digest:finalDigest})
  });
  assert.equal((await receiver.receive(h,senderSig,r,{
   ...recipientSig,signature:'A'.repeat(86)+'=='
  })).readiness,'BLOCKED');
  assert.equal((await writer.query(
   'SELECT count(*)::int AS n FROM palaco_audit_checkpoint_custody.receipts'
  )).rows[0].n,0);
  const received=await receiver.receive(h,senderSig,r,recipientSig);
  assert.equal(received.readiness,'AUDIT_CHECKPOINT_CUSTODIED_NON_AUTHORIZING');
  assert.equal(received.authorization,'DENY');assert.equal(received.go13,'HOLD');
  assert.equal((await observer.inspect()).readiness,
   'AUDIT_CUSTODY_HISTORY_VERIFIED_NON_AUTHORIZING');
  assert.equal((await receiver.receive(h,senderSig,r,recipientSig)).readiness,
   'BLOCKED');
  for(const q of [
   'DELETE FROM palaco_audit_checkpoint_custody.receipts',
   'UPDATE palaco_audit_checkpoint_custody.receipts SET sequence=3',
   'TRUNCATE palaco_audit_checkpoint_custody.receipts',
   'ALTER TABLE palaco_audit_checkpoint_custody.receipts DISABLE TRIGGER custody_append_guard'
  ])await assert.rejects(writer.query(q),e=>e.code==='42501');
  await assert.rejects(custodian.query(
   'DELETE FROM palaco_audit_checkpoint_custody.receipts WHERE namespace=$1',
   [namespace]),e=>e.code==='23514');
  // A privileged primary archive restore must not destroy independent custody.
  await source.query('DROP SCHEMA palaco_proof_audit_chain CASCADE');
  await source.query(sql('proof-audit-chain-v6.2.sql'));
  await source.query(add,[namespace,'restricted-reviewer','request-0001',
   'a'.repeat(64),1000,'BLOCKED','PROOF_GATEWAY_BUSY']);
  assert.equal((await observer.inspect()).readiness,
   'AUDIT_CUSTODY_HISTORY_VERIFIED_NON_AUTHORIZING');
  assert.equal((await receiver.receive(h,senderSig,r,recipientSig)).readiness,
   'BLOCKED');
  // Conversely, removing external receipts cannot masquerade as custody.
  await writer.end();writer=null;
  await custodian.query('DROP SCHEMA palaco_audit_checkpoint_custody CASCADE');
  await custodian.query(sql('audit-checkpoint-custody-v6.3.sql'));
  assert.equal((await createAuditCustodyObserver({
   namespace,custodyQuery:q=>custodian.query(q),
   trustRootsProvider:async()=>roots,
   pinnedHeadProvider:async()=>({sequence:2,digest:finalDigest})
  }).inspect()).readiness,'BLOCKED');
 }finally{
  if(writer)await writer.end().catch(()=>{});
  if(source)await source.end().catch(()=>{});
  if(custodian)await custodian.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
