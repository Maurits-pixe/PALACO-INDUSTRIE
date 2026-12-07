'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {inspectPrivileges}=require('../distribution/attestation-succession-privilege-drift-v10.5');
const {attestationBytes,verifyAttestation}=require('../distribution/attestation-succession-authority-attestation-v10.6');
test('v10.6 live catalog inspection detects privilege drift and signs exact evidence',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();
 try{
  for(const file of ['attestation-checkpoint-succession-v10.0.sql','attestation-succession-authority-v10.1.sql'])
   await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  let rows;
  const inspect=()=>inspectPrivileges(async q=>{const r=await c.query(q.text,q.values);rows=r.rows;return r;});
  assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const pair=generateKeyPairSync('ed25519'),keyId='audit-key',databaseId='palaco.ci',challenge=randomBytes(32).toString('hex');
  const root={keyId,enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const registryId='palaco.ci',revision=1,headDigest=randomBytes(32).toString('hex');
  const makeReport=()=>{const p={databaseId,registryId,revision,headDigest,challenge,keyId,rows};return {...p,signature:sign(null,attestationBytes(p),pair.privateKey).toString('base64')};};
  const check=(report,mods={})=>verifyAttestation({report,databaseId,registryId,revision,headDigest,challenge,root,...mods});
  const good=makeReport();
  assert.equal(check(good).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  assert.equal(check(good,{challenge:'0'.repeat(64)}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{databaseId:'other'}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{root:{...root,revoked:true}}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{registryId:'palaco.other'}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{revision:2}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{headDigest:'0'.repeat(64)}).status,'ATTESTATION_UNTRUSTED');
  const changed=structuredClone(good);changed.rows[0].elevated=!changed.rows[0].elevated;
  assert.equal(check(changed).status,'ATTESTATION_UNTRUSTED');
  await c.query('BEGIN');
  try{
   await c.query('GRANT INSERT ON palaco_attestation_succession.checkpoints TO palaco_attestation_reader_v101');
   assert.equal((await inspect()).status,'PRIVILEGE_DRIFT');
   assert.equal(check(makeReport()).status,'ATTESTATION_BLOCKED');
  }finally{await c.query('ROLLBACK');}
  assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  for(const sql of [
   'GRANT EXECUTE ON FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) TO palaco_attestation_writer_v101 WITH GRANT OPTION',
   'ALTER FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) SET search_path=public',
   'ALTER FUNCTION palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb) OWNER TO CURRENT_USER'
  ]){
   await c.query('BEGIN');
   try{
    await c.query(sql);
    assert.equal((await inspect()).status,'PRIVILEGE_DRIFT');
    assert.equal(check(makeReport()).status,'ATTESTATION_BLOCKED');
   }finally{await c.query('ROLLBACK');}
   assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  }
 }finally{await c.end();}
});
