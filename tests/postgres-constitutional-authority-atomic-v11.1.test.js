'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest}=require('../distribution/attestation-checkpoint-succession-v9.7');
const {INSERT}=require('../distribution/attestation-checkpoint-writer-v10.2');
const {inspectPrivileges}=require('../distribution/attestation-succession-privilege-drift-v10.5');
const {attestationBytes,verifyAttestation}=require('../distribution/attestation-succession-authority-attestation-v10.6');
const {ISSUE,CONSUME,reportDigest,createAuthorityGate}=require('../distribution/constitutional-authority-gate-v10.9');
test('v11.1 live atomic constitutional authority gate',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),writer=await connect(),reader=await connect(),issuer=await connect(),a=await connect(),b=await connect(),archive=await connect();
  for(const file of ['attestation-checkpoint-succession-v10.0.sql','attestation-succession-authority-v10.1.sql','constitutional-authority-evidence-v10.7.sql','constitutional-authority-isolation-v10.8.sql','constitutional-authority-atomic-continuity-v11.0.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  for(const [c,role] of [[writer,'palaco_attestation_writer_v101'],[reader,'palaco_attestation_reader_v101'],[issuer,'palaco_constauth_issuer_v108'],[a,'palaco_constauth_consumer_v108'],[b,'palaco_constauth_consumer_v108'],[archive,'palaco_constauth_reader_v108']])
   await c.query('SET ROLE '+role);
  const registryId='palaco.ci.'+randomBytes(8).toString('hex'),databaseId='db.'+randomBytes(8).toString('hex');
  const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const roots=pairs.map((p,i)=>({identityId:'witness-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
  const authority=generateKeyPairSync('ed25519'),keyId='audit-key',root={keyId,enabled:true,revoked:false,publicKeyPem:authority.publicKey.export({type:'spki',format:'pem'})};
  function checkpoint(revision,previousDigest){
   const p={registryId,revision,previousDigest,archiveDigest:randomBytes(32).toString('hex'),count:revision,consumed:0};
   p.witnesses=roots.map((r,i)=>{const w={identityId:r.identityId,keyId:r.keyId};return {...w,signature:sign(null,witnessBytes(p,w),pairs[i].privateKey).toString('base64')};});return p;
  }
  const args=p=>[registryId,p.revision,p.previousDigest,entryDigest(p),p.archiveDigest,p.count,p.consumed,JSON.stringify(p)];
  let head=checkpoint(1,ZERO);
  await writer.query(INSERT,args(head));
  let rows;
  assert.equal((await inspectPrivileges(async q=>{const r=await admin.query(q.text,q.values);rows=r.rows;return r;})).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const gate=(consumer,consumeQuery=q=>consumer.query(q.text,q.values))=>createAuthorityGate({databaseId,registryId,readQuery:q=>reader.query(q.text,q.values),anchorProvider:async()=>({registryId,revision:head.revision,digest:entryDigest(head)}),witnessRootProvider:async q=>roots.find(r=>r.identityId===q.identityId),authorityRootProvider:async()=>root,issueQuery:q=>issuer.query(q.text,q.values),consumeQuery});
  const issue=async()=>{const r=await gate(a).issue();assert.equal(r.status,'CHALLENGE_ISSUED');return r;};
  const reportFor=c=>{const p={databaseId,registryId,revision:c.revision,headDigest:c.headDigest,challenge:c.challenge,keyId,rows};return {...p,signature:sign(null,attestationBytes(p),authority.privateKey).toString('base64')};};
  const queryArgs=p=>[p.challenge,reportDigest(p),JSON.stringify(p)];
  const count=async c=>Number((await archive.query('SELECT count(*) FROM palaco_constitutional_authority.evidence WHERE challenge=$1',[c])).rows[0].count);
  const c=await issue(),report=reportFor(c);
  const forged=structuredClone(report);forged.signature='A'.repeat(86)+'==';
  assert.equal((await gate(a).consume({challenge:c.challenge,report:forged})).status,'ATTESTATION_BLOCKED');
  assert.equal(await count(c.challenge),0);
  const outcomes=await Promise.all([gate(a).consume({challenge:c.challenge,report}),gate(b).consume({challenge:c.challenge,report})]);
  assert.deepEqual(outcomes.map(x=>x.status).sort(),['AUTHORITY_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW','CONSUMPTION_UNCONFIRMED']);
  assert.equal(await count(c.challenge),1);
  const stored=(await archive.query('SELECT report,report_digest FROM palaco_constitutional_authority.evidence WHERE challenge=$1',[c.challenge])).rows[0];
  assert.equal(stored.report_digest,reportDigest(stored.report));
  assert.equal(verifyAttestation({report:stored.report,databaseId,registryId,revision:c.revision,headDigest:c.headDigest,challenge:c.challenge,root}).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  assert.equal((await gate(a).consume({challenge:c.challenge,report})).status,'CONSUMPTION_UNCONFIRMED');
  const rollback=await issue(),rp=reportFor(rollback);
  await a.query('BEGIN');assert.equal((await a.query(CONSUME,queryArgs(rp))).rowCount,1);await a.query('ROLLBACK');
  assert.equal(await count(rollback.challenge),0);
  assert.equal((await gate(a).consume({challenge:rollback.challenge,report:rp})).status,'AUTHORITY_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW');
  const expired={challenge:randomBytes(32).toString('hex'),revision:head.revision,headDigest:entryDigest(head)};
  await admin.query("INSERT INTO palaco_constitutional_authority.issued VALUES($1,$2,$3,$4,$5,clock_timestamp()-interval '2 minutes',clock_timestamp()-interval '1 minute')",[expired.challenge,databaseId,registryId,expired.revision,expired.headDigest]);
  assert.equal((await gate(a).consume({challenge:expired.challenge,report:reportFor(expired)})).status,'CONSUMPTION_UNCONFIRMED');
  const old=await issue(),oldReport=reportFor(old),second=checkpoint(2,entryDigest(head));
  await writer.query('BEGIN');await writer.query(INSERT,args(second));
  await b.query('BEGIN');await b.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(b.query(CONSUME,queryArgs(oldReport)),{code:'55P03'});await b.query('ROLLBACK');
  // Advance exactly after the application's independent checkpoint verification.
  const raced=await gate(a,async q=>{await writer.query('COMMIT');head=second;return a.query(q.text,q.values);}).consume({challenge:old.challenge,report:oldReport});
  assert.equal(raced.status,'CONSUMPTION_UNCONFIRMED');assert.equal(await count(old.challenge),0);
  assert.equal((await issuer.query(ISSUE,[randomBytes(32).toString('hex'),databaseId,registryId,old.revision,old.headDigest])).rowCount,0);
  const fresh=await issue(),freshReport=reportFor(fresh);
  await b.query('BEGIN ISOLATION LEVEL REPEATABLE READ');
  await assert.rejects(b.query(CONSUME,queryArgs(freshReport)),{code:'25001'});await b.query('ROLLBACK');
  assert.equal(await count(fresh.challenge),0);
  await assert.rejects(issuer.query(CONSUME,queryArgs(freshReport)),{code:'42501'});
  await assert.rejects(a.query(ISSUE,[randomBytes(32).toString('hex'),databaseId,registryId,head.revision,entryDigest(head)]),{code:'42501'});
  await assert.rejects(archive.query(CONSUME,queryArgs(freshReport)),{code:'42501'});
  await assert.rejects(a.query('SELECT * FROM palaco_constitutional_authority.evidence'),{code:'42501'});
  const done=await gate(a).consume({challenge:fresh.challenge,report:freshReport});
  assert.equal(done.status,'AUTHORITY_EVIDENCE_RECORDED_PENDING_HUMAN_REVIEW');assert.equal(done.authorization,'DENY');assert.equal(done.go13,'HOLD');
  for(const k of Object.keys(done).filter(k=>k.startsWith('may')))assert.equal(done[k],false);
  await assert.rejects(admin.query('DELETE FROM palaco_constitutional_authority.evidence WHERE challenge=$1',[fresh.challenge]),{code:'23514'});
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
