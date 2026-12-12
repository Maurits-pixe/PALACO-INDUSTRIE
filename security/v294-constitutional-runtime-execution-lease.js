"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,randomBytes}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const registry=require("./v293-durable-constitutional-runtime-generation-registry");
const ledger=require("./v295-constitutional-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v294/constitutional-runtime-lease/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function open(file,readOnly=false){
 if(typeof file!=="string"||!path.isAbsolute(file)||fs.realpathSync.native(file)!==file)deny("unsafe registry path");
 const s=fs.lstatSync(file);if(!s.isFile()||s.nlink!==1)deny("unsafe registry file");
 const db=new DatabaseSync(file,{readOnly,timeout:3000});try{db.exec("PRAGMA trusted_schema=OFF; "+(readOnly?"PRAGMA query_only=ON;":"PRAGMA synchronous=FULL;"));return db;}catch(e){db.close();throw e;}
}
function tx(db,fn){db.exec("BEGIN IMMEDIATE");try{const v=fn();db.exec("COMMIT");return v;}catch(e){db.exec("ROLLBACK");throw e;}}
function head(db,pin,digest,generation){
 const h=db.prepare("SELECT * FROM v293_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].roster!==pin||h[0].digest!==digest||h[0].generation!==generation)deny("lease generation changed");
}
function auditWithLease(file,pin,digest,generation,gate,args,timeoutMs=30000){
 if(!Array.isArray(args)||args.length!==11||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)deny("invalid lease request");
 const g=structuredClone(gate),request=structuredClone(args);
 const checked=registry.auditRegistry(file,pin,digest,generation,g);
 const nonce=randomBytes(32).toString("hex"),binding=hash([DOMAIN,nonce,pin,digest,generation,checked.manifestDigest,request,timeoutMs]);
 const db=open(file);
 try{
 tx(db,()=>{
 head(db,pin,digest,generation);
 db.exec("CREATE TABLE IF NOT EXISTS v294_leases(nonce TEXT PRIMARY KEY NOT NULL,binding TEXT NOT NULL,generation INTEGER NOT NULL,head TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('PENDING','VERIFIED','REJECTED')),result_digest TEXT)");
 ledger.initialize(db,pin);ledger.preflight(db,pin);
 if(db.prepare("SELECT nonce FROM v294_leases WHERE state='PENDING' LIMIT 1").get())deny("pending lease requires review");
 if(db.prepare("SELECT COUNT(*) AS n FROM v294_leases").get().n>=10000)deny("lease capacity exhausted");
 db.prepare("INSERT INTO v294_leases VALUES(?,?,?,?,'PENDING',NULL)").run(nonce,binding,generation,digest);
 ledger.append(db,pin,nonce,binding,generation,digest,"PENDING",null);
 });
 function finalize(state,resultDigest){tx(db,()=>{head(db,pin,digest,generation);ledger.preflight(db,pin);
 if(db.prepare("UPDATE v294_leases SET state=?,result_digest=? WHERE nonce=? AND binding=? AND generation=? AND head=? AND state='PENDING' AND result_digest IS NULL").run(state,resultDigest,nonce,binding,generation,digest).changes!==1)deny("lease continuity failure");ledger.append(db,pin,nonce,binding,generation,digest,state,resultDigest);});}
 let result;
 try{result=registry.auditRegisteredHistoricalArchives(file,pin,digest,generation,g,request,timeoutMs);}catch(e){finalize("REJECTED",null);throw e;}
 const resultDigest=hash([DOMAIN,"RESULT",binding,result]);finalize("VERIFIED",resultDigest);
 return Object.freeze({...result,leaseNonce:nonce,leaseBinding:binding,leaseResultDigest:resultDigest,leaseFinalized:true,cooperativeGenerationFreeze:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
function auditLeases(file,pin,digest,generation){
 const db=open(file,true);try{db.exec("BEGIN");head(db,pin,digest,generation);
 const rows=db.prepare("SELECT * FROM v294_leases ORDER BY nonce LIMIT 10001").all(),counts={PENDING:0,VERIFIED:0,REJECTED:0};
 if(rows.length>10000)deny("lease capacity exhausted");
 for(const r of rows){
 if(!/^[a-f0-9]{64}$/.test(r.nonce)||!/^[a-f0-9]{64}$/.test(r.binding)||!Object.hasOwn(counts,r.state)||!Number.isSafeInteger(r.generation)||r.generation<1||r.generation>generation)deny("invalid lease history");
 const gen=db.prepare("SELECT digest FROM v293_generations WHERE generation=?").get(r.generation);
 if(!gen||gen.digest!==r.head||(r.state==="PENDING"&&(r.generation!==generation||r.head!==digest))||(r.state==="VERIFIED"?(typeof r.result_digest!=="string"||!/^[a-f0-9]{64}$/.test(r.result_digest)):r.result_digest!==null))deny("lease evidence mismatch");
 counts[r.state]++;
 }
 if(counts.PENDING>1)deny("overlapping leases");
 return Object.freeze({leasesChecked:rows.length,counts:Object.freeze(counts),recoveryReviewRequired:counts.PENDING>0,leaseHistoryDigest:hash([DOMAIN,"SNAPSHOT",pin,rows.map(r=>[r.nonce,r.binding,r.generation,r.head,r.state,r.result_digest])]),historicalResultsReverified:false,externalLeaseAnchorAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,auditWithLease,auditLeases};
