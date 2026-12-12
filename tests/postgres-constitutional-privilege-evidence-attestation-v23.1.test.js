'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign,randomBytes}=require('node:crypto');
const {inspectPrivileges}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-drift-v22.9');
const {attestationBytes,verifyAttestation}=require('../distribution/constitutional-authority-archive-recovery-snapshot-authority-custody-evidence-history-attestation-privilege-attestation-v23.0');
test('v23.1 live PostgreSQL signed constitutional privilege evidence custody drift',{skip:process.env.PALACO_TEST_POSTGRES!=='1',timeout:45000},async()=>{
 const {Client}=require('pg');
 const c=new Client({connectionString:process.env.PALACO_TEST_DATABASE_URL});await c.connect();
 try{
  // Workflow runs v22.8 first; reuse its isolated test schema, never production.
  const scope={databaseId:'db.privcustody.audit',registryId:'palaco.privcustody.audit',revision:1,headDigest:randomBytes(32).toString('hex'),challenge:randomBytes(32).toString('hex')};
  const pair=generateKeyPairSync('ed25519'),root={enabled:true,revoked:false,keyId:'audit-v230',publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})};
  const query=async q=>c.query(q.text,q.values);
  const observe=async()=>{let rows;const audit=await inspectPrivileges(async q=>{const r=await query(q);rows=r.rows;return r;});return {audit,rows};};
  const signed=rows=>{const report={protocol:'23.0',...scope,keyId:root.keyId,rows};const bytes=attestationBytes(report);assert.ok(bytes);report.signature=sign(null,bytes,pair.privateKey).toString('base64');return report;};
  const check=(report,mods={})=>{const r=verifyAttestation({report,...scope,root,...mods});assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);return r;};
  const baseline=await observe();
  assert.equal(baseline.audit.status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW',JSON.stringify(baseline.audit));
  const report=signed(baseline.rows);
  assert.equal(check(report).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  const table='palaco_privilege_evidence_custody.checkpoints',fn='palaco_privilege_evidence_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb)';
  const cases=[
   ['ALTER FUNCTION '+fn+' OWNER TO palaco_privcustody_reader_v225','owner'],
   ['GRANT SELECT ON '+table+' TO PUBLIC','unexpected_table_acl'],
   ['GRANT SELECT (revision) ON '+table+' TO palaco_privcustody_writer_v225','unexpected_column_acl'],
   ['GRANT CREATE ON SCHEMA palaco_privilege_evidence_custody TO palaco_privcustody_reader_v225','create_schema'],
   ['GRANT EXECUTE ON FUNCTION '+fn+' TO PUBLIC','unexpected_execute'],
   ['ALTER ROLE palaco_privcustody_witness_v225 LOGIN','elevated'],
   ['ALTER ROLE palaco_privcustody_reader_v225 INHERIT','elevated'],
   ['GRANT SELECT ON '+table+' TO palaco_privcustody_reader_v225 WITH GRANT OPTION','unexpected_table_acl'],
   ['GRANT palaco_privcustody_reader_v225 TO palaco_privcustody_writer_v225','membership'],
   ['ALTER FUNCTION '+fn+' SECURITY INVOKER','definer'],
   ['ALTER FUNCTION '+fn+' RESET search_path','config'],
   ['ALTER TABLE '+table+' DISABLE TRIGGER custody_immutable','guard_shape'],
   ['ALTER TABLE '+table+' ENABLE ROW LEVEL SECURITY','durable_table'],
   ["CREATE FUNCTION palaco_privilege_evidence_custody.test_replacement_guard() RETURNS trigger LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END;'; DROP TRIGGER custody_insert ON "+table+"; CREATE TRIGGER custody_insert BEFORE INSERT ON "+table+" FOR EACH ROW EXECUTE FUNCTION palaco_privilege_evidence_custody.test_replacement_guard()",'guard_shape']
  ];
  for(const [sql,field] of cases){
   await c.query('BEGIN');
   try{
    if(field==='owner')await c.query('GRANT CREATE ON SCHEMA palaco_privilege_evidence_custody TO palaco_privcustody_reader_v225');
    await c.query(sql);const changed=await observe();
    assert.equal(changed.audit.status,'PRIVILEGE_DRIFT',sql);
    assert.ok(changed.audit.findings.some(x=>x.endsWith(':'+field)),JSON.stringify(changed.audit));
    // RESET search_path produces null; strict canonical format must reject it.
    if(field==='config'){assert.equal(attestationBytes({...report,rows:changed.rows}),null);}
    else assert.equal(check(signed(changed.rows)).status,'ATTESTATION_BLOCKED',sql);
   }finally{await c.query('ROLLBACK');}
   assert.equal((await observe()).audit.status,'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW',sql);
  }
  for(const mods of [{challenge:'0'.repeat(64)},{headDigest:'0'.repeat(64)},{revision:2},{databaseId:'other'},{registryId:'other.registry'},{root:{...root,revoked:true}},{root:{...root,enabled:false}},{root:{...root,keyId:'other-key'}}])assert.equal(check(report,mods).status,'ATTESTATION_UNTRUSTED');
  for(const altered of [{...report,protocol:'21.5'},{...report,signature:'A'.repeat(86)+'=='},{...report,extra:true},{...report,rows:[report.rows[0],report.rows[0],...report.rows.slice(2)]}])assert.equal(check(altered).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check({...report,rows:report.rows.map((r,i)=>i===0?{...r,extra:true}:r)}).status,'ATTESTATION_UNTRUSTED');
  assert.equal(check({...report,rows:report.rows.slice().reverse()}).status,'ATTESTATION_MATCH_PENDING_HUMAN_REVIEW');
  assert.equal(check({...report,rows:report.rows.map((r,i)=>i===0?{...r,elevated:!r.elevated}:r)}).status,'ATTESTATION_UNTRUSTED');
 }finally{await c.end();}
});
