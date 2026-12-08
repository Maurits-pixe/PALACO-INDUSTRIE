"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {generateKeyPairSync,sign,createHash}=require("node:crypto");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const a=require("../security/v217-durable-split-view-incident-register");
const c=require("../security/v218-independent-incident-checkpoint-attestation");
const m=require("../security/v220-independent-external-incident-custody");
function fixture(){
 const id="archive",head=a.genesis(id);
 const keys=ids=>ids.map(id=>({id,...generateKeyPairSync("ed25519")}));
 const w=keys(["w1","w2"]),k=keys(["c1","c2"]);
 const pins=ks=>ks.map(x=>({id:x.id,publicKeyPem:x.publicKey.export({type:"spki",format:"pem"}).toString()}));
 const wp=pins(w),kp=pins(k);
 function cp(sequence,incidentCount,incidentHead,previousCheckpoint){
 const record={domain:c.DOMAIN,archiveId:id,sequence,incidentCount,incidentHead,previousCheckpoint};
 return {record,signatures:w.map(x=>({witnessId:x.id,signature:sign(null,c.checkpointPayload(record),x.privateKey).toString("base64")}))};
 }
 function receipt(checkpoint,sequence,previousReceipt,overrides={}){
 const record={domain:m.DOMAIN,archiveId:id,sequence,checkpointDigest:c.checkpointDigest(checkpoint),incidentHead:checkpoint.record.incidentHead,incidentCount:checkpoint.record.incidentCount,previousReceipt,...overrides};
 return {record,signatures:k.map(x=>({custodianId:x.id,signature:sign(null,m.receiptPayload(record),x.privateKey).toString("base64")}))};
 }
 const first=cp(1,0,head,c.checkpointGenesis(id)),second=cp(2,1,"a".repeat(64),c.checkpointDigest(first));
 const r1=receipt(first,1,m.receiptGenesis(id)),r2=receipt(second,2,m.receiptDigest(r1));
 function run(receipts=[r1,r2],custodians=kp,tip=m.receiptDigest(r2),forbidden=[]){
 return m.verifyCustodyReceipts(id,[first,second],wp,c.checkpointDigest(second),second.record.incidentHead,1,receipts,custodians,tip,forbidden);
 }
 return {id,head,w,k,wp,kp,first,second,r1,r2,receipt,run};
}
test("two signed historical custody receipts accepted without authorization",()=>{const f=fixture(),v=f.run();assert.equal(v.receiptsChecked,2);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.authorization,"DENY");assert.equal(v.releaseAllowed,false);});
test("missing receipt rejected",()=>{const f=fixture();assert.throws(()=>f.run([f.r1]),/missing or surplus/);});
test("surplus receipt rejected",()=>{const f=fixture();assert.throws(()=>f.run([f.r1,f.r2,f.r2]),/missing or surplus/);});
test("stale external receipt tip rejected",()=>{const f=fixture();assert.throws(()=>f.run(undefined,undefined,m.receiptDigest(f.r1)),/tip mismatch/);});
test("valid signatures on wrong checkpoint rejected",()=>{const f=fixture(),bad=f.receipt(f.second,2,m.receiptDigest(f.r1),{checkpointDigest:"b".repeat(64)});assert.throws(()=>f.run([f.r1,bad],undefined,m.receiptDigest(bad)),/binding or continuity/);});
test("valid signatures on wrong previous receipt rejected",()=>{const f=fixture(),bad=f.receipt(f.second,2,"b".repeat(64));assert.throws(()=>f.run([f.r1,bad],undefined,m.receiptDigest(bad)),/binding or continuity/);});
test("forged signature rejected even with recomputed tip",()=>{const f=fixture();f.r2.signatures[0].signature=Buffer.alloc(64).toString("base64");assert.throws(()=>f.run(),/signature mismatch/);});
test("witness key reused as custodian rejected",()=>{const f=fixture();assert.throws(()=>f.run(undefined,[{...f.wp[0],id:"c1"},f.kp[1]]),/identity or key reuse/);});
test("duplicate custody key under distinct identity rejected",()=>{const f=fixture();assert.throws(()=>f.run(undefined,[f.kp[0],{...f.kp[0],id:"c2"}]),/identity or key reuse/);});
test("externally forbidden custody fingerprint rejected",()=>{const f=fixture(),fp=createHash("sha256").update(f.k[0].publicKey.export({type:"spki",format:"der"})).digest("hex");assert.throws(()=>f.run(undefined,undefined,undefined,[fp]),/identity or key reuse/);});
test("duplicate signer rejected",()=>{const f=fixture();f.r2.signatures[1]=f.r2.signatures[0];assert.throws(()=>f.run([f.r1,f.r2],undefined,"b".repeat(64)),/duplicate custodian/);});
test("empty local archive replay plus signed custody claim",t=>{const f=fixture(),dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v220-")));t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));const file=path.join(dir,"archive.sqlite"),db=new a.DurableSplitViewIncidentRegister(file,f.id);try{db.bootstrap(f.head);}finally{db.close();}const v=m.verifyIncidentCustody(file,f.id,[f.first],f.wp,c.checkpointDigest(f.first),f.head,0,[f.r1],f.kp,m.receiptDigest(f.r1),[]);assert.equal(v.checkpointsReplayed,1);assert.equal(v.actualExternalRetentionVerified,false);assert.equal(v.releaseAllowed,false);});
