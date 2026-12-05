'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {attestationBytes}=require('../distribution/forensic-succession-attestation-v8.6');
const {inspectPrivileges}=require('../distribution/forensic-succession-privilege-drift-v8.5');
const {ISSUE,CONSUME,createAttestationGate}=require('../distribution/attestation-consumption-gate-v8.8');
test('v9.0 end-to-end issuance, signature, expiry, concurrent replay and privilege boundary',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:30000},async()=>{
 const {Client}=require('pg');
 const clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),issuer=await connect(),a=await connect(),b=await connect(),reader=await connect();
  for(const file of ['forensic-checkpoint-succession-v8.1.sql','forensic-succession-boundary-v8.3.sql','forensic-succession-owner-v8.4.sql','attestation-challenge-v8.7.sql','attestation-authority-boundary-v8.9.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  let rows;
  assert.equal((await inspectPrivileges(async q=>{const r=await admin.query(q.text,q.values);rows=r.rows;return r;})).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  for(const [client,role] of [[issuer,'issuer'],[a,'consumer'],[b,'consumer'],[reader,'reader']])
   await client.query('SET ROLE palaco_attest_'+role+'_v89');
  const pair=generateKeyPairSync('ed25519'),keyId='audit-key',databaseId='palaco.ci.'+randomBytes(8).toString('hex');
  const root={keyId,enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const query=c=>q=>c.query(q.text,q.values);
  const gate=c=>createAttestationGate({issueQuery:query(issuer),consumeQuery:query(c),rootProvider:async()=>root});
  const first=gate(a),second=gate(b);
  const issued=await first.issue(databaseId);
  assert.equal(issued.status,'CHALLENGE_ISSUED');
  const challenge=issued.challenge;
  assert.match(challenge,/^[a-f0-9]{64}$/);
  function reportFor(ch){const p={databaseId,challenge:ch,keyId,rows};return {...p,signature:sign(null,attestationBytes(p),pair.privateKey).toString('base64')};}
  const report=reportFor(challenge),request={report,databaseId,challenge};
  assert.equal((await first.consume({...request,report:{...report,signature:'A'.repeat(86)+'=='}})).status,'ATTESTATION_BLOCKED');
  assert.equal((await first.consume({...request,databaseId:'other'})).status,'ATTESTATION_BLOCKED');
  const results=await Promise.all([first.consume(request),second.consume(request)]);
  assert.deepEqual(results.map(r=>r.status).sort(),['ATTESTATION_RECORDED_PENDING_HUMAN_REVIEW','CONSUMPTION_UNCONFIRMED']);
  assert.ok(results.every(r=>r.authorization==='DENY'&&r.go13==='HOLD'&&r.mayRetry===false));
  const winner=results.find(r=>r.reportDigest);
  const stored=await reader.query('SELECT report_digest FROM palaco_attestation_challenge.receipts WHERE challenge=$1',[challenge]);
  assert.equal(stored.rowCount,1);assert.equal(stored.rows[0].report_digest,winner.reportDigest);
  assert.equal((await first.consume(request)).status,'CONSUMPTION_UNCONFIRMED');
  const expired=randomBytes(32).toString('hex');
  await admin.query("INSERT INTO palaco_attestation_challenge.issued(challenge,database_id,issued_at,expires_at) VALUES($1,$2,clock_timestamp()-interval '2 minutes',clock_timestamp()-interval '1 minute')",[expired,databaseId]);
  assert.equal((await first.consume({report:reportFor(expired),databaseId,challenge:expired})).status,'CONSUMPTION_UNCONFIRMED');
  await assert.rejects(issuer.query(CONSUME,[challenge,databaseId,'a'.repeat(64)]),{code:'42501'});
  await assert.rejects(a.query(ISSUE,[randomBytes(32).toString('hex'),databaseId]),{code:'42501'});
  await assert.rejects(reader.query(CONSUME,[challenge,databaseId,'a'.repeat(64)]),{code:'42501'});
  await assert.rejects(a.query('INSERT INTO palaco_attestation_challenge.receipts(challenge,database_id,report_digest) VALUES($1,$2,$3)',[expired,databaseId,'a'.repeat(64)]),{code:'42501'});
  await assert.rejects(reader.query('DELETE FROM palaco_attestation_challenge.receipts WHERE challenge=$1',[challenge]),{code:'42501'});
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
