'use strict';
// v10.5 read-only privilege inspection. Strict unprovisioned group-role baseline.
const ROLES=['palaco_attestation_writer_v101','palaco_attestation_reader_v101','palaco_attestation_witness_v101','palaco_attestation_executor_v101'];
const TABLE='palaco_attestation_succession.checkpoints';
const FN='palaco_attestation_succession.append_checkpoint(text,bigint,text,text,text,integer,integer,jsonb)';
const SELECT=`SELECT r.rolname,
 (r.rolcanlogin OR r.rolsuper OR r.rolcreatedb OR r.rolcreaterole OR r.rolreplication OR r.rolbypassrls) AS elevated,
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
 EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(p.proacl,pg_catalog.acldefault('f',p.proowner))) a WHERE a.privilege_type='EXECUTE' AND (a.grantee NOT IN(p.proowner,(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1)) OR (a.grantee<>p.proowner AND a.is_grantable))) AS unexpected_execute
 FROM pg_catalog.pg_roles r
 CROSS JOIN pg_catalog.pg_proc p
 JOIN pg_catalog.pg_namespace n ON n.oid=p.pronamespace
 JOIN pg_catalog.pg_class t ON t.relnamespace=n.oid AND t.relname='checkpoints'
 WHERE r.rolname=ANY($2::text[]) AND p.oid=pg_catalog.to_regprocedure($3)`;
const outcome=(status,findings)=>Object.freeze({status,findings:Object.freeze(findings),authorization:'DENY',go13:'HOLD',mayAdvance:false,mayPublish:false,mayInstall:false,mayRestore:false,mayRetry:false,maySynchronize:false,mayReconcile:false});
function assess(rows){
 if(!Array.isArray(rows)||rows.length!==4)return outcome('PRIVILEGE_UNTRUSTED',[]);
 const seen=new Set(),findings=[];
 for(const r of rows){
  const i=ROLES.indexOf(r?.rolname);
  if(i<0||seen.has(i))return outcome('PRIVILEGE_UNTRUSTED',[]);
  seen.add(i);
  const expected={elevated:false,membership:false,usage:i!==2,create_schema:false,read_table:i===1||i===3,insert_table:i===3,extra_table:false,read_column:i===1||i===3,insert_column:i===3,execute_fn:i===0||i===3,owner:ROLES[3],definer:true,unexpected_execute:false};
  for(const [k,v] of Object.entries(expected))if(r[k]!==v)findings.push(r.rolname+':'+k);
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
