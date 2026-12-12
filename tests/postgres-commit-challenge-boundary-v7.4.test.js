'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
test('v7.4 role separation and concurrent consumption in disposable PostgreSQL',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();return c;};
 const admin=await connect(),issuer=await connect(),gate=await connect(),other=await connect();
 const prefix='palaco_commit_challenge';
 try{
  for(const file of ['commit-challenge-v7.1.sql','commit-challenge-boundary-v7.4.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  await issuer.query('SET ROLE palaco_challenge_issuer_v74');
  await gate.query('SET ROLE palaco_challenge_gate_v74');
  await other.query('SET ROLE palaco_challenge_gate_v74');
  const c=require('node:crypto').randomBytes(32).toString('hex'),b='a'.repeat(64);
  await issuer.query('INSERT INTO '+prefix+'.issued VALUES($1,$2)',[c,b]);
  await assert.rejects(issuer.query('INSERT INTO '+prefix+'.consumed VALUES($1,$2)',[c,b]),{code:'42501'});
  await assert.rejects(issuer.query('SELECT '+prefix+'.lock_for_gate()'),{code:'42501'});
  await assert.rejects(gate.query('INSERT INTO '+prefix+'.issued VALUES($1,$2)',['b'.repeat(64),b]),{code:'42501'});
  await gate.query('BEGIN');
  await gate.query('SELECT '+prefix+'.lock_for_gate()');
  await other.query('BEGIN');
  await other.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(other.query('SELECT '+prefix+'.lock_for_gate()'),{code:'55P03'});
  await other.query('ROLLBACK');
  await gate.query('INSERT INTO '+prefix+'.consumed VALUES($1,$2)',[c,b]);
  await gate.query('COMMIT');
  const r=await other.query('INSERT INTO '+prefix+'.consumed VALUES($1,$2) ON CONFLICT DO NOTHING RETURNING challenge',[c,b]);
  assert.equal(r.rowCount,0);
  await assert.rejects(gate.query('DELETE FROM '+prefix+'.consumed WHERE challenge=$1',[c]),{code:'42501'});
 }finally{await Promise.allSettled([admin.end(),issuer.end(),gate.end(),other.end()]);}
});
