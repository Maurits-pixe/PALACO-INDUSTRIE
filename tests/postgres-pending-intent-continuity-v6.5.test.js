'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO}=require('../distribution/proof-audit-chain-v6.2');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {INTENTS}=require('../distribution/audit-transfer-pending-v6.4');
const {VERSION,nextDigest,witnessBytes,createPendingIntentContinuityVerifier}=
 require('../distribution/pending-intent-continuity-v6.5');
test('independent PostgreSQL signed witness detects privileged pending intent rollback',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg');
 const base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let pending,witness;
 await admin.connect();
 try{
  const names=['palaco_v65_pending_ci','palaco_v65_witness_ci'];
  for(const name of names){
   if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
    await admin.query('CREATE DATABASE '+name);
  }
  const url=name=>{const v=new URL(base);v.pathname='/'+name;return v.toString();};
  pending=new Client({connectionString:url(names[0])});
  witness=new Client({connectionString:url(names[1])});
  await Promise.all([pending.connect(),witness.connect()]);
  const ddl=name=>fs.readFileSync(path.join(__dirname,'../distribution/sql',name),'utf8');
  await pending.query(ddl('audit-transfer-pending-v6.4.sql'));
  await witness.query(ddl('pending-intent-witness-v6.5.sql'));
  const namespace='palaco.v65ci';
  const sender=generateKeyPairSync('ed25519'),auditor=generateKeyPairSync('ed25519');
  const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
   enabled:true,revoked:false,
   publicKeyPem:sender.publicKey.export({type:'spki',format:'pem'})};
  const witnessRoot={witnessId:'external-witness',keyId:'witness-key',
   enabled:true,revoked:false,
   publicKeyPem:auditor.publicKey.export({type:'spki',format:'pem'})};
  const add=[
   'INSERT INTO palaco_audit_transfer_pending.intents',
   '(namespace,sequence,digest,handoff_digest,nonce,issued_at_ms,',
   'due_at_ms,handoff,sender_signature)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb)'
  ].join(' ');
  let digest=ZERO,pinnedDigest=null;
  const rows=[];
  for(let i=0;i<2;i++){
   const h={schemaVersion:HANDOFF,namespace,sequence:i+1,
    digest:(i+1).toString(16).repeat(64),
    previousCheckpointSequence:i,
    previousCheckpointDigest:i?'1'.repeat(64):ZERO,
    senderId:'audit-issuer',recipientId:'audit-custodian',
    nonce:'nonce-000'+i,issuedAtMs:1000+i*100,
    expiresAtMs:5000+i*100,authorization:'DENY',go13:'HOLD',
    purpose:'AUDIT_CHECKPOINT_ONLY'};
   const signature={algorithm:'Ed25519',keyId:'issuer-key',
    signature:sign(null,handoffBytes(h),sender.privateKey).toString('base64')};
   await pending.query(add,[namespace,i+1,h.digest,handoffDigest(h),h.nonce,
    h.issuedAtMs,2000+i*100,JSON.stringify(h),JSON.stringify(signature)]);
   const row={namespace,sequence:String(i+1),digest:h.digest,
    handoff_digest:handoffDigest(h),nonce:h.nonce,
    issued_at_ms:String(h.issuedAtMs),due_at_ms:String(2000+i*100),
    handoff:h,sender_signature:signature};
   rows.push(row);
   digest=nextDigest(digest,row);
   if(i===0)pinnedDigest=digest;
  }
  const statement={schemaVersion:VERSION,namespace,checkpointNumber:1,
   intentCount:2,lastSequence:2,intentChainDigest:digest,
   witnessId:'external-witness',observedAtMs:2500,
   authorization:'DENY',go13:'HOLD',
   purpose:'INDEPENDENT_PENDING_INTENT_OBSERVATION_NO_AUTHORITY'};
  const signature=sign(null,witnessBytes(statement),auditor.privateKey).toString('base64');
  const addWitness=[
   'INSERT INTO palaco_pending_intent_witness.checkpoints',
   '(namespace,checkpoint_number,intent_count,last_sequence,',
   'intent_chain_digest,witness_id,key_id,observed_at_ms,signature)',
   'VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)'
  ].join(' ');
  await witness.query(addWitness,[namespace,1,2,2,digest,
   'external-witness','witness-key',2500,signature]);
  const verifier=createPendingIntentContinuityVerifier({
   namespace,intentQuery:q=>pending.query(q),witnessQuery:q=>witness.query(q),
   trustRootsProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot,
   pinnedHeadProvider:async()=>({count:1,sequence:1,digest:pinnedDigest})
  });
  const accepted=await verifier.inspect();
  assert.equal(accepted.readiness,'PENDING_INTENT_HISTORY_WITNESSED_NON_AUTHORIZING');
  assert.equal(accepted.authorization,'DENY');assert.equal(accepted.go13,'HOLD');
  assert.equal(accepted.mayPublish,false);
  await assert.rejects(pending.query(
   'DELETE FROM palaco_audit_transfer_pending.intents WHERE namespace=$1',
   [namespace]),e=>e.code==='23514');
  await assert.rejects(witness.query(
   'UPDATE palaco_pending_intent_witness.checkpoints SET intent_count=1 WHERE namespace=$1',
   [namespace]),e=>e.code==='23514');
  await assert.rejects(witness.query(
   'DELETE FROM palaco_pending_intent_witness.checkpoints WHERE namespace=$1',
   [namespace]),e=>e.code==='23514');
  await assert.rejects(witness.query(
   'TRUNCATE palaco_pending_intent_witness.checkpoints'),e=>e.code==='23514');
  // The independent signed checkpoint survives a privileged source restore.
  await pending.query('DROP SCHEMA palaco_audit_transfer_pending CASCADE');
  await pending.query(ddl('audit-transfer-pending-v6.4.sql'));
  const row=rows[0];
  await pending.query(add,[namespace,1,row.digest,row.handoff_digest,row.nonce,
   1000,2000,JSON.stringify(row.handoff),JSON.stringify(row.sender_signature)]);
  assert.deepEqual((await verifier.inspect()).findings,
   ['PENDING_WITNESS_COUNT_ROLLBACK']);
  // A vanished external witness also blocks, even if source was present.
  await witness.query('DROP SCHEMA palaco_pending_intent_witness CASCADE');
  await witness.query(ddl('pending-intent-witness-v6.5.sql'));
  assert.equal((await verifier.inspect()).readiness,'BLOCKED');
 }finally{
  if(pending)await pending.end().catch(()=>{});
  if(witness)await witness.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
