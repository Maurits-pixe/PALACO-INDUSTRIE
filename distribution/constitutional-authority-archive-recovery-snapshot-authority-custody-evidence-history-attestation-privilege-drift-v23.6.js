'use strict';
// v23.6 post-atomic read-only constitutional privilege evidence custody privilege inspection. Strict unprovisioned group-role baseline.
const ROLES=['palaco_privcustody_writer_v225','palaco_privcustody_reader_v225','palaco_privcustody_witness_v225','palaco_privcustody_executor_v225','palaco_privatt_executor_v233'];
const COLUMNS=['database_id','entry_digest','registry_id','revision'];
const ALL_COLUMNS=['database_id','registry_id','revision','previous_digest','entry_digest','snapshot_digest','record_count','pending_count','consumed_count','legacy_count','current_count','evidence','snapshot_rows','recorded_at'].sort();
const TABLE='palaco_privilege_evidence_custody.checkpoints';
const FN='palaco_privilege_evidence_custody.append_checkpoint(text,text,bigint,text,text,text,integer,integer,integer,integer,integer,jsonb,jsonb)';
const SELECT=`SELECT r.rolname,
 (r.rolinherit OR r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls) AS elevated,
 EXISTS(SELECT 1 FROM pg_catalog.pg_auth_members m WHERE m.member=r.oid OR m.roleid=r.oid) AS membership,
 pg_catalog.has_schema_privilege(r.oid,n.oid,'USAGE') AS usage,
 pg_catalog.has_schema_privilege(r.oid,n.oid,'CREATE') AS create_schema,
 pg_catalog.has_table_privilege(r.oid,t.oid,'SELECT') AS read_table,
 pg_catalog.has_table_privilege(r.oid,t.oid,'INSERT') AS insert_table,
 (pg_catalog.has_table_privilege(r.oid,t.oid,'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')
 OR pg_catalog.has_any_column_privilege(r.oid,t.oid,'UPDATE,REFERENCES')) AS extra_table,
 pg_catalog.has_any_column_privilege(r.oid,t.oid,'SELECT') AS read_column,
 pg_catalog.has_any_column_privilege(r.oid,t.oid,'INSERT') AS insert_column,
 pg_catalog.has_function_privilege(r.oid,p.oid,'EXECUTE') AS execute_fn,
 pg_catalog.pg_get_userbyid(p.proowner) AS owner,
 p.prosecdef AS definer,p.proconfig AS config,
 ARRAY(SELECT col.attname::text FROM pg_catalog.pg_attribute col WHERE col.attrelid=t.oid AND col.attnum>0 AND NOT col.attisdropped AND pg_catalog.has_column_privilege(r.oid,t.oid,col.attnum,'SELECT') ORDER BY col.attname::text COLLATE "C") AS readable_columns,
 (t.relkind='r' AND t.relpersistence='p' AND NOT t.relrowsecurity AND NOT t.relforcerowsecurity) AS durable_table,
 (SELECT count(*)=2 AND count(*) FILTER(WHERE tgname='custody_insert' AND tgenabled IN ('O','A') AND tgtype=7 AND tgfoid=pg_catalog.to_regprocedure('palaco_privilege_evidence_custody.guard()'))=1 AND count(*) FILTER(WHERE tgname='custody_immutable' AND tgenabled IN ('O','A') AND tgtype=58 AND tgfoid=pg_catalog.to_regprocedure('palaco_privilege_evidence_custody.guard()'))=1 FROM pg_catalog.pg_trigger g WHERE g.tgrelid=t.oid AND NOT g.tgisinternal) AS guard_shape,
 EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(t.relacl,pg_catalog.acldefault('r',t.relowner))) a WHERE a.grantee<>t.relowner AND (a.is_grantable OR NOT ((a.grantee=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=($2::text[])[2]) AND a.privilege_type='SELECT') OR (a.grantee=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=($2::text[])[4]) AND a.privilege_type IN ('SELECT','INSERT'))))) AS unexpected_table_acl,
 EXISTS(SELECT 1 FROM pg_catalog.pg_attribute col CROSS JOIN LATERAL pg_catalog.aclexplode(col.attacl) a WHERE col.attrelid=t.oid AND col.attnum>0 AND NOT col.attisdropped AND (a.grantee<>(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=($2::text[])[5]) OR a.privilege_type<>'SELECT' OR a.is_grantable OR col.attname::text NOT IN('database_id','registry_id','revision','entry_digest'))) AS unexpected_column_acl,
 EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(n.nspacl,pg_catalog.acldefault('n',n.nspowner))) a WHERE a.grantee<>n.nspowner AND (a.is_grantable OR a.privilege_type<>'USAGE' OR a.grantee NOT IN(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=ANY(ARRAY[($2::text[])[1],($2::text[])[2],($2::text[])[4],($2::text[])[5]])))) AS unexpected_schema_acl,
 EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.privilege_type='EXECUTE' AND (a.grantee NOT IN(p.proowner,(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1)) OR (a.grantee<>p.proowner AND a.is_grantable))) AS unexpected_execute
 FROM pg_catalog.pg_roles r
 CROSS JOIN pg_catalog.pg_proc p
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_class t ON t.relnamespace=n.oid AND t.relname='checkpoints'
 WHERE r.rolname=ANY($2::text[]) AND p.oid=pg_catalog.to_regprocedure($3)`;
const outcome=(status,findings)=>Object.freeze({status,findings:Object.freeze(findings),authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function assess(rows){
 if(!Array.isArray(rows)||rows.length!==5)return outcome('PRIVILEGE_UNTRUSTED',[]);
 const seen=new Set(),findings=[];
 const fields=['rolname','elevated','membership','usage','create_schema','read_table','insert_table','extra_table','read_column','insert_column','execute_fn','owner','definer','config','durable_table','guard_shape','unexpected_table_acl','unexpected_column_acl','unexpected_schema_acl','unexpected_execute','readable_columns'];
 for(const r of rows){
  if(!r||typeof r!=='object'||Array.isArray(r)||Object.keys(r).length!==fields.length||fields.some(k=>!Object.hasOwn(r,k)))return outcome('PRIVILEGE_UNTRUSTED',[]);
  const i=ROLES.indexOf(r.rolname);
  if(i<0||seen.has(i))return outcome('PRIVILEGE_UNTRUSTED',[]);
  seen.add(i);
  const expected={elevated:false,membership:false,usage:i!==2,create_schema:false,read_table:i===1||i===3,insert_table:i===3,extra_table:false,read_column:i===1||i===3||i===4,insert_column:i===3,execute_fn:i===0||i===3,owner:ROLES[3],definer:true,durable_table:true,guard_shape:true,unexpected_execute:false,unexpected_table_acl:false,unexpected_column_acl:false,unexpected_schema_acl:false};
  for(const [k,v] of Object.entries(expected))if(r[k]!==v)findings.push(r.rolname+':'+k);
  const expectedColumns=i===4?COLUMNS:i===1||i===3?ALL_COLUMNS:[];
  if(!Array.isArray(r.readable_columns)||r.readable_columns.some(c=>typeof c!=='string')||JSON.stringify(r.readable_columns.slice().sort())!==JSON.stringify(expectedColumns))findings.push(r.rolname+':readable_columns');
  if(!Array.isArray(r.config)||r.config.length!==1||r.config[0]!=='search_path=pg_catalog, pg_temp')findings.push(r.rolname+':config');
 }
 return outcome(findings.length?'PRIVILEGE_DRIFT':'PRIVILEGE_BASELINE_MATCH_PENDING_HUMAN_REVIEW',findings);
}
async function inspectPrivileges(readQuery){
 try{
  const r=await readQuery({text:SELECT,values:[ROLES[0],ROLES.slice(),FN]});
  if(!Array.isArray(r?.rows)||r.rowCount!==r.rows.length)return outcome('PRIVILEGE_UNTRUSTED',[]);
  return assess(r.rows);
 }catch(_){return outcome('PRIVILEGE_UNTRUSTED',[]);}
}
module.exports={SELECT,assess,inspectPrivileges};
