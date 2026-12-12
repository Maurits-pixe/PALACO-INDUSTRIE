"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const m=require("../security/v227-durable-network-incident-registry");
const id="archive",g=m.genesis(id),n="a".repeat(64),b="b".repeat(64),code="TRANSPORT_REJECTED";
function fixture(t){
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v227-"))),file=path.join(dir,"incidents.sqlite"),db=new m.NetworkIncidentRegistry(file,id);
 t.after(()=>{try{db.close();}catch{}fs.rmSync(dir,{recursive:true,force:true});});
 db.bootstrap(g);return {dir,file,db};
}
test("empty archive audit",t=>{const f=fixture(t);assert.equal(m.auditNetworkIncidents(f.file,id,g,0).incidentsChecked,0);});
test("two incident entries replay with external anchor",t=>{const f=fixture(t),a=f.db.append(n,b,code,g,0),z=f.db.append("c".repeat(64),b,"RESPONSE_REJECTED",a.digest,1);const v=m.auditNetworkIncidents(f.file,id,z.digest,2);assert.equal(v.incidentsChecked,2);assert.equal(v.authorization,"DENY");assert.equal(v.releaseAllowed,false);});
test("duplicate nonce denied",t=>{const f=fixture(t),a=f.db.append(n,b,code,g,0);assert.throws(()=>f.db.append(n,b,code,a.digest,1),/duplicate/);});
test("stale writer denied",t=>{const f=fixture(t),other=new m.NetworkIncidentRegistry(f.file,id);try{f.db.append(n,b,code,g,0);assert.throws(()=>other.append("c".repeat(64),b,code,g,0),/head mismatch/);}finally{other.close();}});
test("rollback against external head denied",t=>{const f=fixture(t);f.db.append(n,b,code,g,0);assert.throws(()=>m.auditNetworkIncidents(f.file,id,g,0),/head mismatch/);});
test("invalid code denied",t=>{const f=fixture(t);assert.throws(()=>f.db.append(n,b,"arbitrary",g,0),/invalid incident code/);});
test("invalid challenge binding denied",t=>{const f=fixture(t);assert.throws(()=>f.db.append(n,"bad",code,g,0),/invalid digest/);});
test("reinitialization denied",t=>{const f=fixture(t);assert.throws(()=>f.db.bootstrap(g),/initialized/);});
test("tampered incident rejected",t=>{const f=fixture(t),a=f.db.append(n,b,code,g,0),d=new DatabaseSync(f.file);try{d.exec("UPDATE v227_incidents SET code='RESPONSE_REJECTED'");}finally{d.close();}assert.throws(()=>m.auditNetworkIncidents(f.file,id,a.digest,1),/digest mismatch/);});
test("deleted incident rejected",t=>{const f=fixture(t),a=f.db.append(n,b,code,g,0),d=new DatabaseSync(f.file);try{d.exec("DELETE FROM v227_incidents");}finally{d.close();}assert.throws(()=>m.auditNetworkIncidents(f.file,id,a.digest,1),/incomplete/);});
test("read-only audit does not create missing file",t=>{const f=fixture(t),missing=path.join(f.dir,"missing.sqlite");assert.throws(()=>m.auditNetworkIncidents(missing,id,g,0));assert.equal(fs.existsSync(missing),false);});
test("symbolic link denied",t=>{const f=fixture(t),link=path.join(f.dir,"link.sqlite");fs.symlinkSync(f.file,link);assert.throws(()=>m.auditNetworkIncidents(link,id,g,0),/unsafe/);});
