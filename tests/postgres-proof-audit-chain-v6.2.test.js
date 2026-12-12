'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path');
const {createProofVerificationGateway,VERSION}=
 require('../distribution/manifest-proof-gateway-v6.1');
const {createChainedAuditWriter,createChainedAuditVerifier}=
 require('../distribution/proof-audit-chain-v6.2');
test('restricted PG audit chain records busy, detects corrupt history and privileged rollback',{
 skip:process.env.PALACO_TEST_POSTGRES!=='1'
},async()=>{
 const {Client}=require('pg');
 const base=new URL(process.env.PALACO_TEST_DATABASE_URL);
 const admin=new Client({connectionString:base.toString()});
 let db,writer;
 await admin.connect();
 try{
  const name='palaco_v62_audit_chain_ci',namespace='palaco.audit-v62';
  if(!(await admin.query('SELECT 1 FROM pg_database WHERE datname=$1',[name])).rowCount)
   await admin.query('CREATE DATABASE '+name);
  const target=new URL(base);target.pathname='/'+name;
  db=new Client({connectionString:target.toString()});await db.connect();
  const ddl=fs.readFileSync(path.join(__dirname,
   '../distribution/sql/proof-audit-chain-v6.2.sql'),'utf8');
  await db.query(ddl);
  const role='palaco_v62_audit_appender';
  await db.query("CREATE ROLE "+role+" LOGIN PASSWORD 'ci_only_v62'");
  await db.query('REVOKE ALL ON SCHEMA palaco_proof_audit_chain FROM PUBLIC');
  await db.query('REVOKE ALL ON palaco_proof_audit_chain.events FROM PUBLIC');
  await db.query('REVOKE ALL ON FUNCTION palaco_proof_audit_chain.append_event(text,text,text,text,bigint,text,text) FROM PUBLIC');
  await db.query('GRANT USAGE ON SCHEMA palaco_proof_audit_chain TO '+role);
  await db.query('GRANT SELECT,INSERT ON palaco_proof_audit_chain.events TO '+role);
  await db.query('GRANT EXECUTE ON FUNCTION palaco_proof_audit_chain.append_event(text,text,text,text,bigint,text,text) TO '+role);
  await db.query('ALTER TABLE palaco_proof_audit_chain.events ENABLE ROW LEVEL SECURITY');
  await db.query("CREATE POLICY audit_v62_read ON palaco_proof_audit_chain.events FOR SELECT TO "+role+" USING(namespace='palaco.audit-v62')");
  await db.query("CREATE POLICY audit_v62_insert ON palaco_proof_audit_chain.events FOR INSERT TO "+role+" WITH CHECK(namespace='palaco.audit-v62')");
  const url=new URL(target);url.username=role;url.password='ci_only_v62';
  writer=new Client({connectionString:url.toString()});await writer.connect();
  const chained=createChainedAuditWriter({namespace,query:q=>writer.query(q)});
  let release;
  const wait=new Promise(resolve=>{release=resolve;});
  let entered;
  const entering=new Promise(resolve=>{entered=resolve;});
  const verifier={namespace,
   verifyInclusion:async()=>{entered();await wait;return {
    readiness:'INDEPENDENT_INCLUSION_VERIFIED_NON_AUTHORIZING',
    authorization:'DENY',go13:'HOLD',mayPublish:false};},
   verifyConsistency:async()=>({readiness:'BLOCKED'})};
  let now=1000;
  const gateway=createProofVerificationGateway({
   namespace,principalId:'restricted-reviewer',verifier,clock:()=>now,
   auditAppend:event=>chained.append(event)
  });
  const request=id=>({schemaVersion:VERSION,namespace,
   requestId:id,kind:'inclusion',envelope:{proof:'ci-only'}});
  const first=gateway.handle(request('request-0001'));
  await entering;
  const busy=await gateway.handle(request('request-0002'));
  assert.deepEqual(busy.findings,['PROOF_GATEWAY_BUSY']);
  release();
  assert.equal((await first).readiness,'PROOF_GATEWAY_VERIFIED_NON_AUTHORIZING');
  const rows=await writer.query(
   'SELECT * FROM palaco_proof_audit_chain.events WHERE namespace=$1 ORDER BY event_sequence',
   [namespace]);
  assert.equal(rows.rowCount,2);
  assert.deepEqual(rows.rows.map(x=>x.finding),['PROOF_GATEWAY_BUSY',null]);
  assert.deepEqual(rows.rows.map(x=>x.event_sequence),['1','2']);
  const independentPin={sequence:2,digest:rows.rows[1].event_digest};
  const observer=createChainedAuditVerifier({
   namespace,query:q=>writer.query(q),
   pinnedHeadProvider:async()=>independentPin
  });
  assert.equal((await observer.inspect()).readiness,
   'PROOF_AUDIT_CHAIN_VERIFIED_NON_AUTHORIZING');
  for(const statement of [
   'UPDATE palaco_proof_audit_chain.events SET readiness=$1',
   'DELETE FROM palaco_proof_audit_chain.events',
   'TRUNCATE palaco_proof_audit_chain.events',
   'ALTER TABLE palaco_proof_audit_chain.events DISABLE TRIGGER audit_chain_no_change'
  ]){
   await assert.rejects(writer.query(statement,
    statement.includes('$1')?['BLOCKED']:[]),e=>e.code==='42501');
  }
  await assert.rejects(db.query(
   'DELETE FROM palaco_proof_audit_chain.events WHERE namespace=$1',
   [namespace]),e=>e.code==='23514');
  // Privileged schema restore removes all but first event; out-of-band pin
  // persists independently from the compromised audit database.
  await writer.end();writer=null;
  await db.query('DROP SCHEMA palaco_proof_audit_chain CASCADE');
  await db.query(ddl);
  await db.query(
   'SELECT * FROM palaco_proof_audit_chain.append_event($1,$2,$3,$4,$5::bigint,$6,$7)',
   [namespace,'restricted-reviewer','request-0002',
    rows.rows[0].request_digest,now,rows.rows[0].readiness,
    rows.rows[0].finding]);
  const restored=createChainedAuditVerifier({
   namespace,query:q=>db.query(q),
   pinnedHeadProvider:async()=>independentPin
  });
  assert.deepEqual((await restored.inspect()).findings,
   ['AUDIT_CHAIN_ROLLBACK_OR_FORK']);
  // Absence of independent pin is always a fail-closed HOLD.
  assert.equal((await createChainedAuditVerifier({
   namespace,query:q=>db.query(q),pinnedHeadProvider:async()=>null
  }).inspect()).readiness,'BLOCKED');
 }finally{
  if(writer)await writer.end().catch(()=>{});
  if(db)await db.end().catch(()=>{});
  await admin.end().catch(()=>{});
 }
});
