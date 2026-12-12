'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
test('v7.5 proof entrypoint privileges and atomic recording',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});
 await c.connect();
 try{
  for(const file of ['commit-challenge-v7.1.sql','commit-challenge-boundary-v7.4.sql','commit-challenge-proof-v7.5.sql'])
   await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  const ch=require('node:crypto').randomBytes(32).toString('hex'),b='a'.repeat(64),d='b'.repeat(64),p='c'.repeat(64);
  await c.query('INSERT INTO palaco_commit_challenge.issued VALUES($1,$2)',[ch,b]);
  await c.query('SET ROLE palaco_challenge_gate_v74');
  await assert.rejects(c.query('INSERT INTO palaco_commit_challenge.consumed VALUES($1,$2)',[ch,b]),{code:'42501'});
  const sql='SELECT * FROM palaco_commit_challenge.consume_with_proof($1,$2,$3,$4,$5)';
  await assert.rejects(c.query(sql,[ch,b,d,1,'bad']),{code:'22023'});
  await c.query('BEGIN');
  assert.equal((await c.query(sql,[ch,b,d,1,p])).rowCount,1);
  await c.query('ROLLBACK');
  assert.equal((await c.query('SELECT * FROM palaco_commit_challenge.consumption_proofs WHERE challenge=$1',[ch])).rowCount,0);
  assert.equal((await c.query(sql,[ch,b,d,1,p])).rowCount,1);
  assert.equal((await c.query(sql,[ch,b,d,1,p])).rowCount,0);
  const proof=await c.query('SELECT * FROM palaco_commit_challenge.consumption_proofs WHERE challenge=$1',[ch]);
  assert.equal(proof.rows[0].proof_digest,p);
  await assert.rejects(c.query('DELETE FROM palaco_commit_challenge.consumption_proofs WHERE challenge=$1',[ch]),{code:'42501'});
  await c.query('RESET ROLE');
  await c.query('SET ROLE palaco_challenge_issuer_v74');
  await assert.rejects(c.query(sql,[ch,b,d,1,p]),{code:'42501'});
 }finally{await c.end();}
});
