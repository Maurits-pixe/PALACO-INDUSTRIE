'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {inspectPrivileges}=require('../distribution/forensic-succession-privilege-drift-v8.5');
const {attestationBytes,verifyAttestation}=require('../distribution/forensic-succession-attestation-v8.6');
test('v8.6 live catalog inspection detects privilege drift and signs exact evidence',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();
 try{
  for(const file of ['forensic-checkpoint-succession-v8.1.sql','forensic-succession-boundary-v8.3.sql','forensic-succession-owner-v8.4.sql'])
   await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  let rows;
  const inspect=()=>inspectPrivileges(async q=>{const r=await c.query(q.text,q.values);rows=r.rows;return r;});
  assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const pair=generateKeyPairSync('ed25519'),keyId='audit-key',databaseId='palaco.ci',challenge=randomBytes(32).toString('hex');
  const root={keyId,enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const makeReport=()=>{const p={databaseId,challenge,keyId,rows};return {...p,signature:sign(null,attestationBytes(p),pair.privateKey).toString('base64')};};
  const check=(report,mods={})=>verifyAttestation({report,databaseId,challenge,root,...mods});
  const good=makeReport();
  assert.equal(check(good).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  assert.equal(check(good,{challenge:'0'.repeat(64)}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{databaseId:'other'}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check(good,{root:{...root,revoked:true}}).status,'ATTESTATION_UNTRUSTED');
  const changed=structuredClone(good);changed.rows[0].elevated=!changed.rows[0].elevated;
  assert.equal(check(changed).status,'ATTESTATION_UNTRUSTED');
  await c.query('BEGIN');
  try{
   await c.query('GRANT INSERT ON palaco_forensic_succession.checkpoints TO palaco_succession_reader_v83');
   assert.equal((await inspect()).status,'PRIVILEGE_DRIFT');
   assert.equal(check(makeReport()).status,'ATTESTATION_BLOCKED');
  }finally{await c.query('ROLLBACK');}
  assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
 }finally{await c.end();}
});
