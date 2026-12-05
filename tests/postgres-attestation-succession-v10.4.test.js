'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,witnessBytes,entryDigest}=require('../distribution/attestation-checkpoint-succession-v9.7');
const {INSERT,createSuccessionWriter}=require('../distribution/attestation-checkpoint-writer-v10.2');
const {createSuccessionReader}=require('../distribution/attestation-checkpoint-reader-v10.3');
test('v10.4 attestation succession authority, concurrent forks and independent readback',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:30000},async()=>{
 const {Client}=require('pg'),clients=[];
 const connect=async()=>{const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();clients.push(c);return c;};
 try{
  const admin=await connect(),a=await connect(),b=await connect(),reader=await connect(),witness=await connect();
  for(const file of ['attestation-checkpoint-succession-v10.0.sql','attestation-succession-authority-v10.1.sql'])
   await admin.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  for(const [client,role] of [[a,'writer'],[b,'writer'],[reader,'reader'],[witness,'witness']])
   await client.query('SET ROLE palaco_attestation_'+role+'_v101');
  const registryId='palaco.ci.'+randomBytes(8).toString('hex');
  const pairs=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
  const roots=pairs.map((p,i)=>({identityId:'witness-'+i,keyId:'key-'+i,enabled:true,revoked:false,publicKeyPem:p.publicKey.export({type:'spki',format:'pem'})}));
  const rootProvider=async q=>roots.find(r=>r.identityId===q.identityId);
  function make(revision,previousDigest,archiveDigest){
   const p={registryId,revision,previousDigest,archiveDigest,count:revision,consumed:0};
   p.witnesses=roots.map((r,i)=>{const w={identityId:r.identityId,keyId:r.keyId};return {...w,signature:sign(null,witnessBytes(p,w),pairs[i].privateKey).toString('base64')};});
   return p;
  }
  const first=make(1,ZERO,'a'.repeat(64)),second=make(2,entryDigest(first),'b'.repeat(64)),fork=make(2,entryDigest(first),'c'.repeat(64));
  const args=p=>[registryId,p.revision,p.previousDigest,entryDigest(p),p.archiveDigest,p.count,p.consumed,JSON.stringify(p)];
  const anchor=p=>({registryId,revision:p.revision,digest:entryDigest(p)});
  const writer=(c,p)=>createSuccessionWriter({registryId,appendQuery:q=>c.query(q.text,q.values),anchorProvider:async()=>anchor(p),rootProvider});
  assert.equal((await writer(a,first).append([first])).status,'CHECKPOINT_RECORDED_PENDING_HUMAN_REVIEW');
  const forged=structuredClone(second);forged.witnesses[0].signature='A'.repeat(86)+'==';
  assert.equal((await writer(a,forged).append([first,forged])).status,'APPEND_UNCONFIRMED');
  await a.query('BEGIN');await a.query(INSERT,args(second));
  await b.query('BEGIN');await b.query("SET LOCAL lock_timeout='200ms'");
  await assert.rejects(b.query(INSERT,args(fork)),{code:'55P03'});
  await b.query('ROLLBACK');await a.query('COMMIT');
  assert.equal((await writer(b,fork).append([first,fork])).status,'APPEND_UNCONFIRMED');
  const inspect=p=>createSuccessionReader({registryId,readQuery:q=>reader.query(q.text,q.values),anchorProvider:async()=>anchor(p),rootProvider}).inspect();
  const result=await inspect(second);assert.equal(result.status,'STORED_SUCCESSION_INSPECTED_PENDING_HUMAN_REVIEW');assert.equal(result.revision,2);assert.equal(result.authorization,'DENY');assert.equal(result.go13,'HOLD');
  assert.equal((await inspect(fork)).status,'STORED_SUCCESSION_UNTRUSTED');
  assert.equal((await inspect(first)).status,'STORED_SUCCESSION_UNTRUSTED');
  await assert.rejects(a.query('SELECT * FROM palaco_attestation_succession.checkpoints'),{code:'42501'});
  await assert.rejects(a.query('INSERT INTO palaco_attestation_succession.checkpoints SELECT * FROM palaco_attestation_succession.checkpoints'),{code:'42501'});
  await assert.rejects(reader.query(INSERT,args(fork)),{code:'42501'});
  await assert.rejects(witness.query(INSERT,args(fork)),{code:'42501'});
  await assert.rejects(reader.query('DELETE FROM palaco_attestation_succession.checkpoints WHERE registry_id=$1',[registryId]),{code:'42501'});
  await assert.rejects(admin.query('DELETE FROM palaco_attestation_succession.checkpoints WHERE registry_id=$1',[registryId]),{code:'23514'});
  const owner=await admin.query("SELECT r.rolname,r.rolcanlogin,r.rolsuper,p.prosecdef,p.proconfig FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_roles r ON r.oid=p.proowner WHERE p.oid=pg_catalog.to_regprocedure('palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)')");
  assert.equal(owner.rowCount,1);assert.equal(owner.rows[0].rolname,'palaco_attestation_executor_v101');assert.equal(owner.rows[0].rolcanlogin,false);assert.equal(owner.rows[0].rolsuper,false);assert.equal(owner.rows[0].prosecdef,true);assert.deepEqual(owner.rows[0].proconfig,['search_path=pg_catalog, pg_temp']);
 }finally{await Promise.allSettled(clients.map(c=>c.end()));}
});
