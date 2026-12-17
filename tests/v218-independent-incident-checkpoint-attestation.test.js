"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const m=require("../security/v218-independent-incident-checkpoint-attestation");
const {genesis,DurableSplitViewIncidentRegister}=require("../security/v217-durable-split-view-incident-register");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
function fixture(){
 const id="archive",ws=["a","b"].map(id=>{const k=generateKeyPairSync("ed25519");return {id,k};});
 const pins=ws.map(w=>({id:w.id,publicKeyPem:w.k.publicKey.export({type:"spki",format:"pem"}).toString()}));
 function cp(sequence,incidentCount,incidentHead,previousCheckpoint){
 const record={domain:m.DOMAIN,archiveId:id,sequence,incidentCount,incidentHead,previousCheckpoint};
 return {record,signatures:ws.map(w=>({witnessId:w.id,signature:sign(null,m.checkpointPayload(record),w.k.privateKey).toString("base64")}))};}
 const first=cp(1,0,genesis(id),m.checkpointGenesis(id)),second=cp(2,1,"a".repeat(64),m.checkpointDigest(first));
 const verify=(chain=[first,second],p=pins,tip=m.checkpointDigest(second),head=second.record.incidentHead,count=1)=>m.verifyCheckpointChain(chain,id,p,tip,head,count,[]);
 return {id,pins,first,second,cp,verify};
}
test("valid signed checkpoints remain DENY",()=>{const f=fixture(),v=f.verify();assert.equal(v.checkpointsChecked,2);assert.equal(v.authorization,"DENY");assert.equal(v.releaseAllowed,false);});
test("stale external tip rejected",()=>{const f=fixture();assert.throws(()=>f.verify(undefined,undefined,m.checkpointDigest(f.first)),/DENY/);});
test("wrong external count rejected",()=>{const f=fixture();assert.throws(()=>f.verify(undefined,undefined,undefined,undefined,2),/DENY/);});
test("wrong external incident head rejected",()=>{const f=fixture();assert.throws(()=>f.verify(undefined,undefined,undefined,"b".repeat(64)),/DENY/);});
test("tampered signed record rejected",()=>{const f=fixture();f.second.record.incidentHead="b".repeat(64);assert.throws(()=>f.verify(),/signature mismatch/);});
test("duplicate key under alias rejected",()=>{const f=fixture();assert.throws(()=>f.verify(undefined,[f.pins[0],{...f.pins[0],id:"b"}]),/DENY/);});
test("validly signed rollback rejected",()=>{const f=fixture();const cp=f.cp(2,0,genesis(f.id),m.checkpointDigest(f.first));assert.throws(()=>f.verify([f.first,cp],undefined,m.checkpointDigest(cp),genesis(f.id),0),/DENY/);});
test("validly signed wrong predecessor rejected",()=>{const f=fixture();const cp=f.cp(2,1,"a".repeat(64),"b".repeat(64));assert.throws(()=>f.verify([f.first,cp],undefined,m.checkpointDigest(cp)),/DENY/);});
test("empty archive terminal audit and no release",()=>{const f=fixture(),dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v218-")));try{const file=path.join(dir,"incident.sqlite"),db=new DurableSplitViewIncidentRegister(file,f.id);try{db.bootstrap(genesis(f.id));}finally{db.close();}const v=m.verifyIncidentArchive(file,f.id,[f.first],f.pins,m.checkpointDigest(f.first),genesis(f.id),0,[]);assert.equal(v.incidentCount,0);assert.equal(v.releaseAllowed,false);}finally{fs.rmSync(dir,{recursive:true,force:true});}});
