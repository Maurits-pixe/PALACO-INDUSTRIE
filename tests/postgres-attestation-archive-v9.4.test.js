'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {attestationBytes}=require('../distribution/forensic-succession-attestation-v8.6');
const {inspectPrivileges}=require('../distribution/forensic-succession-privilege-drift-v8.5');
const {CONSUME,createArchivedAttestationGate}=require('../distribution/attestation-archive-gate-v9.3');
const {reportDigest,reverifyEvidence}=require('../distribution/attestation-evidence-reverification-v9.2');
test('v9.4 archive rollback, concurrent replay and independent readback',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:30000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),issuer=await connect(),a=await connect(),b=await connect(),reader=await connect();
  for(const file of ['forensic-checkpoint-succession-v8.1.sql','forensic-succession-boundary-v8.3.sql','forensic-succession-owner-v8.4.sql','attestation-challenge-v8.7.sql','attestation-authority-boundary-v8.9.sql','attestation-evidence-archive-v9.1.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  let rows;
  assert.equal((await inspectPrivileges(async q=>{const r=await admin.query(q.text,q.values);rows=r.rows;return r;})).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  for(const [client,role] of [[issuer,'issuer'],[a,'consumer'],[b,'consumer'],[reader,'reader']])
   await client.query('SET ROLE palaco_attest_'+role+'_v89');
  const pair=generateKeyPairSync('ed25519'),keyId='audit-key',databaseId='palaco.ci.'+randomBytes(8).toString('hex');
  const root={keyId,enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const query=c=>q=>c.query(q.text,q.values);
  const gate=c=>createArchivedAttestationGate({issueQuery:query(issuer),consumeQuery:query(c),rootProvider:async()=>root});
  const first=gate(a),second=gate(b);
  const issued=await first.issue(databaseId);
  assert.equal(issued.status,'CHALLENGE_ISSUED');
  const challenge=issued.challenge,p={databaseId,challenge,keyId,rows};
  const report={...p,signature:sign(null,attestationBytes(p),pair.privateKey).toString('base64')};
  const request={report,databaseId,challenge},digest=reportDigest(report);
  const read=async()=>reader.query('SELECT r.challenge,r.database_id,r.report_digest,e.report FROM palaco_attestation_challenge.receipts r LEFT JOIN palaco_attestation_challenge.evidence e USING(challenge) WHERE r.challenge=$1',[challenge]);
  assert.equal((await first.consume({...request,report:{...report,signature:'A'.repeat(86)+'=='}})).status,'ATTESTATION_BLOCKED');
  assert.equal((await read()).rowCount,0);
  // Force a failure after the receipt insertion, inside the archive statement.
  await admin.query("ALTER TABLE palaco_attestation_challenge.evidence ADD CONSTRAINT v94_test_failure CHECK (challenge <> '"+challenge+"')");
  try{
   await assert.rejects(a.query(CONSUME,[challenge,databaseId,digest,JSON.stringify(report)]),{code:'23514'});
   assert.equal((await read()).rowCount,0);
   assert.equal((await reader.query('SELECT * FROM palaco_attestation_challenge.evidence WHERE challenge=$1',[challenge])).rowCount,0);
  }finally{await admin.query('ALTER TABLE palaco_attestation_challenge.evidence DROP CONSTRAINT v94_test_failure');}
  const results=await Promise.all([first.consume(request),second.consume(request)]);
  assert.deepEqual(results.map(r=>r.status).sort(),['ATTESTATION_RECORDED_PENDING_HUMAN_REVIEW','CONSUMPTION_UNCONFIRMED']);
  assert.ok(results.every(r=>r.authorization==='DENY'&&r.go13==='HOLD'&&r.mayRetry===false));
  const stored=await read();assert.equal(stored.rowCount,1);
  const receipt=stored.rows[0];assert.deepEqual(receipt.report,report);
  const verify=mods=>reverifyEvidence({report:receipt.report,receipt,databaseId,challenge,root,...mods});
  assert.equal(verify().status,'EVIDENCE_REVERIFIED_PENDING_HUMAN_REVIEW');
  assert.equal(verify({receipt:{...receipt,report_digest:'0'.repeat(64)}}).status,'EVIDENCE_UNTRUSTED');
  assert.equal(verify({root:{...root,revoked:true}}).status,'EVIDENCE_UNTRUSTED');
  assert.equal(verify({report:{...report,databaseId:'other'}}).status,'EVIDENCE_UNTRUSTED');
  assert.equal((await first.consume(request)).status,'CONSUMPTION_UNCONFIRMED');
  await assert.rejects(a.query('SELECT * FROM palaco_attestation_challenge.consume($1,$2,$3)',[challenge,databaseId,digest]),{code:'42501'});
  await assert.rejects(reader.query('DELETE FROM palaco_attestation_challenge.evidence WHERE challenge=$1',[challenge]),{code:'42501'});
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
