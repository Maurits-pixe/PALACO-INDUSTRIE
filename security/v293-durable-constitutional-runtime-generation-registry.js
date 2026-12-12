"use strict";
const {DatabaseSync}=require("node:sqlite");
const fs=require("node:fs"),path=require("node:path");
const signed=require("./v292-signed-constitutional-runtime-manifest");
const DOMAIN="PALACO-INDUSTRIE/v293/constitutional-runtime-generation-registry/1";
function deny(s){throw new Error("DENY: "+s);}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function safeFile(f,existing){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f||fs.realpathSync.native(path.dirname(f))!==path.dirname(f))deny("unsafe registry path");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe registry file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}return f;
}
function checked(gate,rosterPin){
 const g=structuredClone(gate);
 if(g.rosterPin!==rosterPin)deny("registry roster mismatch");
 const v=signed.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);
 return {g,v};
}
function verifyHead(db,rosterPin,head,generation){
 digest(head);if(!Number.isSafeInteger(generation)||generation<0||generation>1000)deny("invalid external generation");
 const hs=db.prepare("SELECT * FROM v293_head LIMIT 2").all();
 if(hs.length!==1||hs[0].id!==1||hs[0].roster!==rosterPin||hs[0].generation!==generation||hs[0].digest!==head)deny("external runtime registry head mismatch");
 const rows=db.prepare("SELECT generation,digest,evidence FROM v293_generations ORDER BY generation LIMIT 1001").all();
 if(rows.length!==generation)deny("runtime history incomplete");
 let previous=signed.genesis(rosterPin);const chain=[];
 for(let i=0;i<rows.length;i++){
 const row=rows[i];if(row.generation!==i+1||typeof row.evidence!=="string"||Buffer.byteLength(row.evidence)>16384)deny("invalid runtime history");
 const cp=JSON.parse(row.evidence);
 if(cp.record.generation!==i+1||cp.record.previous!==previous||cp.record.rosterDigest!==rosterPin||signed.recordDigest(cp)!==row.digest)deny("runtime history continuity mismatch");
 chain.push(cp);previous=row.digest;
 }
 if(previous!==head)deny("runtime history tip mismatch");return chain;
}
function assertPrefix(old,next){
 if(old.length>next.length)deny("runtime rollback");
 for(let i=0;i<old.length;i++)if(signed.recordDigest(old[i])!==signed.recordDigest(next[i]))deny("conflicting runtime generation");
}
class RuntimeGenerationRegistry{
 #db;#pin;
 constructor(filename,rosterPin){this.#pin=digest(rosterPin);this.#db=new DatabaseSync(safeFile(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v293_head(id INTEGER PRIMARY KEY CHECK(id=1),roster TEXT NOT NULL,generation INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v293_generations(generation INTEGER PRIMARY KEY,digest TEXT NOT NULL UNIQUE,evidence TEXT NOT NULL);");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==signed.genesis(this.#pin))deny("invalid genesis");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v293_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v293_generations").get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v293_head VALUES(1,?,0,?)").run(this.#pin,pin);});}
 register(gate,externalHead,externalGeneration){
 const {g,v}=checked(gate,this.#pin);
 return this.#tx(()=>{
 const old=verifyHead(this.#db,this.#pin,externalHead,externalGeneration);
 if(this.#db.prepare("SELECT name FROM sqlite_schema WHERE type='table' AND name='v294_leases'").get()&&this.#db.prepare("SELECT nonce FROM v294_leases WHERE state='PENDING' LIMIT 1").get())deny("runtime generation frozen by pending lease");
 

 assertPrefix(old,g.chain);
 if(v.generation!==externalGeneration+1)deny("exact next runtime generation required");
 const cp=g.chain[g.chain.length-1],evidence=JSON.stringify(cp);

 if(Buffer.byteLength(evidence)>16384)deny("runtime evidence limit");
 this.#db.prepare("INSERT INTO v293_generations VALUES(?,?,?)").run(v.generation,v.terminalPin,evidence);
 if(this.#db.prepare("UPDATE v293_head SET generation=?,digest=? WHERE id=1 AND generation=? AND digest=?").run(v.generation,v.terminalPin,externalGeneration,externalHead).changes!==1)deny("runtime head CAS conflict");
 return Object.freeze({...v,registryRecorded:true,externalAnchorIndependentlyAuthenticated:false});
 });}
}
// The caller must independently authenticate the current external head.
// Read-only snapshot replay verifies all stored signatures through v292.
function auditRegistry(filename,rosterPin,externalHead,externalGeneration,gate){
 const {g,v}=checked(gate,rosterPin);
 if(v.generation!==externalGeneration||v.terminalPin!==externalHead)deny("runtime gate is not current");
 const db=new DatabaseSync(safeFile(filename,true),{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const stored=verifyHead(db,rosterPin,externalHead,externalGeneration);assertPrefix(stored,g.chain);
 signed.verifyManifest(stored,g.manifest,g.pins,g.forbidden,rosterPin,externalHead,externalGeneration,g.expectedCommit);
 db.exec("COMMIT");return Object.freeze({...v,storedGenerationsChecked:stored.length,historicalSignaturesReverified:true,externalAnchorIndependentlyAuthenticated:false});
 }finally{db.close();}
}
// No fallback. Freshness after the read-only snapshot requires an external
// freeze or lease; this is not an atomic audit-and-execute transaction.
function auditRegisteredHistoricalArchives(filename,rosterPin,head,generation,gate,args,timeoutMs=30000){
 const snapshot=structuredClone(gate),request=structuredClone(args);
 const checked=auditRegistry(filename,rosterPin,head,generation,snapshot);
 const a=signed.auditSignedRuntime(request,snapshot,timeoutMs);
 return Object.freeze({...a,registeredRuntimeGeneration:checked.generation,runtimeRegistryHead:checked.terminalPin,runtimeRegistryReverified:true,atomicAuditAndExecute:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,RuntimeGenerationRegistry,auditRegistry,auditRegisteredHistoricalArchives};
