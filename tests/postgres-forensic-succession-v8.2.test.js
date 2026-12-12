'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest}=require('../distribution/forensic-checkpoint-succession-v8.0');
const INSERT='INSERT INTO palaco_forensic_succession.checkpoints(registry_id,revision,previous_digest,entry_digest,archive_digest,record_count,consumed_count,evidence) VALUES($1,$2,$3,$4,$5,$6,$7,$8::jsonb) RETURNING revision,entry_digest';
const {createSuccessionReader}=require('../distribution/forensic-checkpoint-reader-v8.2');
test('v8.2 concurrent successors and independent stored evidence verification',{skip:process.env.PALACO_TEST_POSTGRES!=='1'},async()=>{
 const {Client}=require('pg');
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();return c;};
 const a=await connect(),b=await connect();
 try{
  await a.query(fs.readFileSync(path.join(__dirname,'../distribution/sql/forensic-checkpoint-succession-v8.1.sql'),'utf8'));
  const registryId='palaco.ci.'+randomBytes(8).toString('hex');
  const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const roots=pairs.map((p,i)=>({identityId:'witness-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
  function make(revision,previousDigest,archiveDigest){
   const p={registryId,revision,previousDigest,archiveDigest,count:revision,consumed:0};
   p.witnesses=roots.map((r,i)=>{const w={identityId:r.identityId,keyId:r.keyId};return {...w,signature:sign(null,witnessBytes(p,w),pairs[i].privateKey).toString('base64')};});
   return p;
  }
  const args=p=>[registryId,p.revision,p.previousDigest,entryDigest(p),p.archiveDigest,p.count,p.consumed,JSON.stringify(p)];
  const first=make(1,ZERO,'a'.repeat(64)),second=make(2,entryDigest(first),'b'.repeat(64)),fork=make(2,entryDigest(first),'c'.repeat(64));
  await a.query(INSERT,args(first));
  await a.query('BEGIN');await a.query(INSERT,args(second));
  await b.query('BEGIN');await b.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(b.query(INSERT,args(fork)),{code:'55P03'});
  await b.query('ROLLBACK');await a.query('COMMIT');
  await assert.rejects(b.query(INSERT,args(fork)),{code:'23514'});
  const reader=createSuccessionReader({registryId,readQuery:async q=>b.query(q.text,q.values),anchorProvider:async()=>({registryId,revision:2,digest:entryDigest(second)}),rootProvider:async q=>roots.find(r=>r.identityId===q.identityId)});
  assert.equal((await reader.inspect()).status,'STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW');
  await assert.rejects(b.query('DELETE FROM palaco_forensic_succession.checkpoints WHERE registry_id=$1',[registryId]),{code:'23514'});
 }finally{await Promise.allSettled([a.end(),b.end()]);}
});
