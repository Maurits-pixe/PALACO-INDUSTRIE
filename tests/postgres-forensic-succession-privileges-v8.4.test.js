'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest}=require('../distribution/forensic-checkpoint-succession-v8.0');
const {INSERT}=require('../distribution/forensic-checkpoint-writer-v8.1');
test('v8.4 restricted definer ownership and effective role privileges',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();
 try{
  for(const file of ['forensic-checkpoint-succession-v8.1.sql','forensic-succession-boundary-v8.3.sql','forensic-succession-owner-v8.4.sql'])
   await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  const r=(await c.query(`SELECT r.rolname,r.rolsuper,r.rolcanlogin,r.rolbypassrls,p.prosecdef,p.proconfig
 FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid=p.proowner
 WHERE p.oid='palaco_forensic_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)'::regprocedure`)).rows[0];
  assert.equal(r.rolname,'palaco_succession_executor_v84');
  assert.equal(r.rolsuper,false);assert.equal(r.rolcanlogin,false);assert.equal(r.rolbypassrls,false);assert.equal(r.prosecdef,true);
  assert.ok(r.proconfig.includes('search_path=pg_catalog, pg_temp'));
  const registryId='palaco.ci.'+randomBytes(8).toString('hex');
  const p={registryId,revision:1,previousDigest:ZERO,archiveDigest:'a'.repeat(64),count:1,consumed:0};
  p.witnesses=[0,1].map(i=>{const pair=generateKeyPairSync('ed25519'),w={identityId:'witness-'+i,keyId:'key-'+i};return {...w,signature:sign(null,witnessBytes(p,w),pair.privateKey).toString('base64')};});
  const args=[registryId,1,ZERO,entryDigest(p),p.archiveDigest,1,0,JSON.stringify(p)];
  const table='palaco_forensic_succession.checkpoints';
  await c.query('SET ROLE palaco_succession_writer_v83');
  await assert.rejects(c.query('SELECT * FROM '+table),{code:'42501'});
  await assert.rejects(c.query('INSERT INTO '+table+'(registry_id) VALUES($1)',[registryId]),{code:'42501'});
  assert.equal((await c.query(INSERT,args)).rowCount,1);
  await c.query('RESET ROLE');
  await c.query('SET ROLE palaco_succession_reader_v83');
  assert.equal((await c.query('SELECT * FROM '+table+' WHERE registry_id=$1',[registryId])).rowCount,1);
  await assert.rejects(c.query(INSERT,args),{code:'42501'});
  await assert.rejects(c.query('DELETE FROM '+table),{code:'42501'});
  await c.query('RESET ROLE');
  await c.query('SET ROLE palaco_succession_witness_v83');
  await assert.rejects(c.query(INSERT,args),{code:'42501'});
  await assert.rejects(c.query('SELECT * FROM '+table),{code:'42501'});
  await c.query('RESET ROLE');
  await c.query('SET ROLE palaco_succession_executor_v84');
  await assert.rejects(c.query('CREATE TABLE palaco_forensic_succession.forbidden_v84(x int)'),{code:'42501'});
  await assert.rejects(c.query('DELETE FROM '+table),{code:'42501'});
 }finally{await c.end();}
});
