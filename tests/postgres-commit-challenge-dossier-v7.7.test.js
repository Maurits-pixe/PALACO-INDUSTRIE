'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
test('v7.7 dossier and consumption share transaction and old entrypoint is revoked',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();
 try{
  for(const file of ['commit-challenge-v7.1.sql','commit-challenge-boundary-v7.4.sql','commit-challenge-proof-v7.5.sql','commit-challenge-dossier-v7.7.sql'])
   await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  const ch=require('node:crypto').randomBytes(32).toString('hex'),b='a'.repeat(64),d='b'.repeat(64),p='c'.repeat(64);
  await c.query('INSERT INTO palaco_commit_challenge.issued VALUES($1,$2)',[ch,b]);
  await c.query('SET ROLE palaco_challenge_gate_v74');
  const sql='SELECT * FROM palaco_commit_challenge.consume_with_dossier($1,$2,$3,$4,$5,$6::jsonb)';
  const dossier={expected:{challenge:ch},pin:{digest:d,revision:1},observations:[{},{}],rows:[]};
  const args=[ch,b,d,1,p,JSON.stringify(dossier)];
  await assert.rejects(c.query('SELECT * FROM palaco_commit_challenge.consume_with_proof($1,$2,$3,$4,$5)',args.slice(0,5)),{code:'42501'});
  await assert.rejects(c.query(sql,[...args.slice(0,5),JSON.stringify({...dossier,observations:[]})]),{code:'22023'});
  await c.query('BEGIN');
  assert.equal((await c.query(sql,args)).rowCount,1);
  await c.query('ROLLBACK');
  for(const table of ['consumed','consumption_proofs','forensic_dossiers'])
   assert.equal((await c.query('SELECT * FROM palaco_commit_challenge.'+table+' WHERE challenge=$1',[ch])).rowCount,0);
  assert.equal((await c.query(sql,args)).rowCount,1);
  assert.equal((await c.query(sql,args)).rowCount,0);
  assert.deepEqual((await c.query('SELECT dossier FROM palaco_commit_challenge.forensic_dossiers WHERE challenge=$1',[ch])).rows[0].dossier,dossier);
  await assert.rejects(c.query('DELETE FROM palaco_commit_challenge.forensic_dossiers WHERE challenge=$1',[ch]),{code:'42501'});
 }finally{await c.end();}
});
