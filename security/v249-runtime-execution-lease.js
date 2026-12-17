"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,randomBytes}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const registry=require("./v248-durable-runtime-generation-registry");
const ledger=require("./v250-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v249/runtime-lease/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function open(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe registry path");
 const s=fs.lstatSync(filename);if(!s.isFile()||s.nlink!==1)deny("unsafe registry file");
 const db=new DatabaseSync(filename,{timeout:3000});db.exec("PRAGMA trusted_schema=OFF; PRAGMA synchronous=FULL");return db;
}
function tx(db,fn){db.exec("BEGIN IMMEDIATE");try{const r=fn();db.exec("COMMIT");return r;}catch(e){db.exec("ROLLBACK");throw e;}}
function head(db,pin,digest,generation){
 const h=db.prepare("SELECT * FROM v248_head LIMIT 2").all();
 if(h.length!==1||h[0].roster!==pin||h[0].digest!==digest||h[0].generation!==generation)deny("lease generation changed");
}
function auditWithLease(filename,pin,digest,generation,gate,...args){
 const g=structuredClone(gate),request=structuredClone(args);
 const checked=registry.auditRegistry(filename,pin,digest,generation,g);
 const nonce=randomBytes(32).toString("hex"),binding=hash([DOMAIN,nonce,pin,digest,generation,checked.manifestDigest,request]);
 const db=open(filename);
 try{
 tx(db,()=>{
 head(db,pin,digest,generation);
 db.exec("CREATE TABLE IF NOT EXISTS v249_leases(nonce TEXT PRIMARY KEY NOT NULL,binding TEXT NOT NULL,generation INTEGER NOT NULL,head TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('PENDING','VERIFIED','REJECTED')))");
 ledger.initialize(db,pin);
 if(db.prepare("SELECT nonce FROM v249_leases WHERE state='PENDING' LIMIT 1").get())deny("pending lease requires review");
 if(db.prepare("SELECT COUNT(*) AS n FROM v249_leases").get().n>=10000)deny("lease capacity exhausted");
 db.prepare("INSERT INTO v249_leases VALUES(?,?,?,?,'PENDING')").run(nonce,binding,generation,digest);
 ledger.append(db,pin,nonce,binding,generation,digest,"PENDING");
 });
 function finalize(state){tx(db,()=>{head(db,pin,digest,generation);if(db.prepare("UPDATE v249_leases SET state=? WHERE nonce=? AND binding=? AND state='PENDING'").run(state,nonce,binding).changes!==1)deny("lease continuity failure");ledger.append(db,pin,nonce,binding,generation,digest,state);});}
 let result;
 try{result=registry.auditRegisteredHistoricalArchives(filename,pin,digest,generation,g,...request);}catch(e){finalize("REJECTED");throw e;}
 finalize("VERIFIED");
 return Object.freeze({...result,leaseNonce:nonce,leaseBinding:binding,leaseFinalized:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,auditWithLease};
