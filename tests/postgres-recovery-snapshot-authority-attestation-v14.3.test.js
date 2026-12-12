'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {randomBytes,generateKeyPairSync,sign}=require('node:crypto');
const {SELECT,inspectPrivileges}=require('../distribution/constitutional-authority-archive-recovery-snapshot-privilege-drift-v14.1');
const {attestationBytes,verifyAttestation}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-attestation-v14.2');
const fs=require('node:fs'),path=require('node:path');
test('v14.3 real PostgreSQL custody ACL observations and signed authority attestation',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg'),c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});
 await c.connect();
 try{
  const existing=await c.query("SELECT to_regclass('palaco_recovery_snapshot_custody.checkpoints') AS t");
  if(!existing.rows[0].t)for(const file of ['constitutional-authority-archive-recovery-snapshot-custody-v13.6.sql','constitutional-authority-archive-recovery-snapshot-isolation-v13.7.sql'])await c.query(fs.readFileSync(path.join(__dirname,'../distribution/sql',file),'utf8'));
  const roles=['palaco_snapshot_writer_v137','palaco_snapshot_reader_v137','palaco_snapshot_witness_v137','palaco_snapshot_executor_v137'];
  const fn='palaco_recovery_snapshot_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,jsonb,jsonb)';
  const read=()=>c.query(SELECT,[roles[0],roles,fn]);
  const inspect=()=>inspectPrivileges(q=>c.query(q.text,q.values));
  const pair=generateKeyPairSync('ed25519'),other=generateKeyPairSync('ed25519');
  const root={keyId:'custody-auditor-key',enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const expected={databaseId:'db.custody',registryId:'palaco.custody',revision:2,headDigest:randomBytes(32).toString('hex'),challenge:randomBytes(32).toString('hex')};
  function signed(rows){
   const report={...expected,keyId:root.keyId,rows};
   report.signature=sign(null,attestationBytes(report),pair.privateKey).toString('base64');
   return report;
  }
  const verify=(report,mods={})=>verifyAttestation({report,...expected,root,...mods});
  assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW');
  const good=signed((await read()).rows);
  const ok=verify(good);
  assert.equal(ok.status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');assert.equal(ok.authorization,'DENY');assert.equal(ok.go13,'HOLD');
  for(const k of Object.keys(ok).filter(k=>k.startsWith('may')))assert.equal(ok[k],false);
  assert.equal(verify({...good,rows:[...good.rows].reverse()}).status,ok.status);
  for(const mods of [{databaseId:'db.other'},{registryId:'palaco.other'},{revision:3},{headDigest:'0'.repeat(64)},{challenge:'0'.repeat(64)},{root:{...root,revoked:true}},{root:{...root,enabled:false}},{root:{...root,publicKeyPem:other.publicKey.export({type:'spki',format:'pem'})}}])assert.equal(verify(good,mods).status,'ATTESTATION_UNTRUSTED');
  const changed=structuredClone(good);changed.rows[0].unexpected_column_acl=!changed.rows[0].unexpected_column_acl;
  assert.equal(verify(changed).status,'ATTESTATION_UNTRUSTED');
  assert.equal(verify({...good,signature:'A'.repeat(86)+'=='}).status,'ATTESTATION_UNTRUSTED');
  const mutations=[
   'GRANT SELECT ON palaco_recovery_snapshot_custody.checkpoints TO palaco_snapshot_writer_v137',
   'GRANT SELECT (revision) ON palaco_recovery_snapshot_custody.checkpoints TO palaco_snapshot_witness_v137',
   'GRANT USAGE ON SCHEMA palaco_recovery_snapshot_custody TO PUBLIC',
   'GRANT EXECUTE ON FUNCTION '+fn+' TO PUBLIC',
   'GRANT EXECUTE ON FUNCTION '+fn+' TO palaco_snapshot_writer_v137 WITH GRANT OPTION',
   'GRANT palaco_snapshot_reader_v137 TO palaco_snapshot_writer_v137',
   'ALTER ROLE palaco_snapshot_writer_v137 INHERIT',
   'ALTER FUNCTION '+fn+' SECURITY INVOKER',
   'ALTER FUNCTION '+fn+' SET search_path TO public',
   'ALTER FUNCTION '+fn+' OWNER TO CURRENT_USER'
  ];
  for(const sql of mutations){
   await c.query('BEGIN');
   try{
    await c.query(sql);
    const drift=await inspect();assert.equal(drift.status,'PRIVILEGE_DRIFT',sql);
    assert.equal(verify(signed((await read()).rows)).status,'ATTESTATION_BLOCKED',sql);
   }finally{await c.query('ROLLBACK');}
   assert.equal((await inspect()).status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW',sql);
  }
  assert.equal(verify(signed([good.rows[0],good.rows[0],good.rows[2],good.rows[3]])).status,'ATTESTATION_BLOCKED');
 }finally{await c.end();}
});
