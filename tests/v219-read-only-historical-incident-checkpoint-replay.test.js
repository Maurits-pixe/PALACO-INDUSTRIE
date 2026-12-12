"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {DatabaseSync}=require("node:sqlite");
const {generateKeyPairSync,sign,createHash}=require("node:crypto");
const a=require("../security/v217-durable-split-view-incident-register");
const c=require("../security/v218-independent-incident-checkpoint-attestation");
const {replayHistoricalIncidentCheckpoints:replay}=require("../security/v219-read-only-historical-incident-checkpoint-replay");
function fixture(t){
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v219-")));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,"incident.sqlite"),id="archive",head=a.genesis(id);
 const db=new a.DurableSplitViewIncidentRegister(file,id);try{db.bootstrap(head);}finally{db.close();}
 const keys=["a","b"].map(id=>({id,...generateKeyPairSync("ed25519")}));
 const pins=keys.map(k=>({id:k.id,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 function cp(sequence,count,digest,prior){const record={domain:c.DOMAIN,archiveId:id,sequence,incidentCount:count,incidentHead:digest,previousCheckpoint:prior};return {record,signatures:keys.map(k=>({witnessId:k.id,signature:sign(null,c.checkpointPayload(record),k.privateKey).toString("base64")}))};}
 const first=cp(1,0,head,c.checkpointGenesis(id));
 function run(filename=file,chain=[first],tip=c.checkpointDigest(chain.at(-1)),externalHead=head,count=0){return replay(filename,id,chain,pins,tip,externalHead,count,[]);}
 function mutate(sql){const d=new DatabaseSync(file);try{d.exec(sql);}finally{d.close();}}
 return {dir,file,id,head,first,cp,run,mutate};
}
test("read-only empty archive matches signed genesis checkpoint",t=>{const f=fixture(t),before=fs.readFileSync(f.file);const v=f.run();assert.equal(v.checkpointsReplayed,1);assert.equal(v.incidentsChecked,0);assert.equal(v.authorization,"DENY");assert.equal(v.releaseAllowed,false);assert.deepEqual(fs.readFileSync(f.file),before);});
test("missing archive is never created",t=>{const f=fixture(t),missing=path.join(f.dir,"missing.sqlite");assert.throws(()=>f.run(missing));assert.equal(fs.existsSync(missing),false);});
test("symbolic link denied",t=>{const f=fixture(t),link=path.join(f.dir,"link.sqlite");fs.symlinkSync(f.file,link);assert.throws(()=>f.run(link),/DENY/);});
test("relative path denied",t=>{const f=fixture(t);assert.throws(()=>f.run("relative.sqlite"),/DENY/);});
test("tampered persisted archive head denied",t=>{const f=fixture(t);f.mutate("UPDATE v217_head SET digest='"+ "a".repeat(64)+"'");assert.throws(()=>f.run(),/archive header mismatch/);});
test("missing incident rows denied despite valid signed terminal checkpoint",t=>{const f=fixture(t),head="a".repeat(64),next=f.cp(2,1,head,c.checkpointDigest(f.first));f.mutate("UPDATE v217_head SET sequence=1,digest='"+head+"'");assert.throws(()=>f.run(f.file,[f.first,next],c.checkpointDigest(next),head,1),/historical replay incomplete/);});
test("surplus incident rows denied",t=>{const f=fixture(t),d="a".repeat(64);f.mutate("INSERT INTO v217_incidents VALUES(1,'"+f.head+"','"+d+"','"+d+"','"+d+"','{}')");assert.throws(()=>f.run(),/sequence or predecessor mismatch/);});
test("invalid signed intermediate genesis denied",t=>{const f=fixture(t),first=f.cp(1,0,"a".repeat(64),c.checkpointGenesis(f.id)),next=f.cp(2,1,"b".repeat(64),c.checkpointDigest(first));assert.throws(()=>f.run(f.file,[first,next],c.checkpointDigest(next),"b".repeat(64),1),/invalid empty archive head/);});
test("tampered signed checkpoint rejected before file access",t=>{const f=fixture(t);f.first.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>f.run(path.join(f.dir,"missing.sqlite")),/signature mismatch/);});
test("malformed evidence hash denied before cryptographic replay",t=>{const f=fixture(t),d="a".repeat(64),next=f.cp(2,1,d,c.checkpointDigest(f.first));f.mutate("UPDATE v217_head SET sequence=1,digest='"+d+"'; INSERT INTO v217_incidents VALUES(1,'"+f.head+"','"+d+"','"+d+"','"+d+"','{}')");assert.throws(()=>f.run(f.file,[f.first,next],c.checkpointDigest(next),d,1),/evidence digest mismatch/);});
