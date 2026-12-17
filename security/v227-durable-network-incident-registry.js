"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const DOMAIN="PALACO-INDUSTRIE/v227/network-incident/1";
const HEX=/^[a-f0-9]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const CODES=new Set(["TRANSPORT_REJECTED","RESPONSE_REJECTED","DEADLINE_EXCEEDED"]);
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function genesis(archiveId){if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");return hash([DOMAIN,"GENESIS",archiveId]);}
function canonicalFile(file,existing){
 if(typeof file!=="string"||!path.isAbsolute(file)||path.normalize(file)!==file||fs.realpathSync.native(path.dirname(file))!==path.dirname(file))deny("unsafe registry path");
 try{const st=fs.lstatSync(file);if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)deny("unsafe registry file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}
 return file;
}
function incidentDigest(archiveId,nonce,challengeBinding,code){
 if(!CODES.has(code))deny("invalid incident code");
 return hash([DOMAIN,"INCIDENT",genesis(archiveId),digest(nonce),digest(challengeBinding),code]);
}
function entryDigest(sequence,prior,incident){
 if(!Number.isSafeInteger(sequence)||sequence<1)deny("invalid sequence");
 return hash([DOMAIN,"ENTRY",sequence,digest(prior),digest(incident)]);
}
function replay(db,archiveId,externalHead,externalCount){
 digest(externalHead);if(!Number.isSafeInteger(externalCount)||externalCount<0||externalCount>10000)deny("invalid incident count");
 const heads=db.prepare("SELECT * FROM v227_head LIMIT 2").all();
 if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||heads[0].sequence!==externalCount||heads[0].digest!==externalHead)deny("incident head mismatch");
 let prior=genesis(archiveId),count=0;const nonces=new Set();
 for(const row of db.prepare("SELECT * FROM v227_incidents ORDER BY sequence").iterate()){
 count++;if(count>externalCount||row.sequence!==count||row.previous_digest!==prior||nonces.has(row.nonce))deny("incident replay or sequence mismatch");
 const incident=incidentDigest(archiveId,row.nonce,row.challenge_binding,row.code);
 const next=entryDigest(count,prior,incident);
 if(row.incident_digest!==incident||row.digest!==next)deny("incident digest mismatch");
 nonces.add(row.nonce);prior=next;
 }
 if(count!==externalCount||prior!==externalHead)deny("incident chain incomplete");
 return Object.freeze({verdict:"LOCAL_TRANSPORT_INCIDENT_CHAIN_ONLY",incidentsChecked:count,digest:prior,authorization:"DENY",releaseAllowed:false});
}
class NetworkIncidentRegistry{
 #db;
 #id;
 constructor(filename,archiveId){
 this.#id=archiveId;genesis(archiveId);
 this.#db=new DatabaseSync(canonicalFile(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v227_head(id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v227_incidents(sequence INTEGER PRIMARY KEY,nonce TEXT NOT NULL UNIQUE,challenge_binding TEXT NOT NULL,code TEXT NOT NULL,previous_digest TEXT NOT NULL,incident_digest TEXT NOT NULL UNIQUE,digest TEXT NOT NULL UNIQUE);");}catch(e){this.#db.close();throw e;}
 }
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const result=fn();this.#db.exec("COMMIT");return result;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(externalGenesis){if(externalGenesis!==genesis(this.#id))deny("invalid genesis anchor");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v227_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v227_incidents").get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v227_head VALUES(1,?,0,?)").run(this.#id,externalGenesis);});}
 append(nonce,challengeBinding,code,externalHead,externalCount){
 const incident=incidentDigest(this.#id,nonce,challengeBinding,code);
 return this.#tx(()=>{
 replay(this.#db,this.#id,externalHead,externalCount);
 if(externalCount>=10000)deny("incident limit");
 if(this.#db.prepare("SELECT nonce FROM v227_incidents WHERE nonce=?").get(nonce))deny("duplicate incident nonce");
 const sequence=externalCount+1,next=entryDigest(sequence,externalHead,incident);
 this.#db.prepare("INSERT INTO v227_incidents VALUES(?,?,?,?,?,?,?)").run(sequence,nonce,challengeBinding,code,externalHead,incident,next);
 if(this.#db.prepare("UPDATE v227_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(sequence,next,externalCount,externalHead).changes!==1)deny("incident CAS conflict");
 return Object.freeze({verdict:"LOCAL_TRANSPORT_INCIDENT_RECORDED_ONLY",sequence,digest:next,authorization:"DENY",releaseAllowed:false});
 });
 }
}
// Independently authenticated anchors are mandatory; incident claims are local,
// not evidence of remote misconduct. This registry is not yet transport-wired.
function auditNetworkIncidents(filename,archiveId,externalHead,externalCount){
 const db=new DatabaseSync(canonicalFile(filename,true),{readOnly:true,timeout:3000});
 let begun=false;
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");begun=true;
 const check=db.prepare("PRAGMA integrity_check").all();
 if(check.length!==1||check[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const result=replay(db,archiveId,externalHead,externalCount);db.exec("COMMIT");begun=false;return result;
 }finally{try{if(begun)db.exec("ROLLBACK");}finally{db.close();}}
}
module.exports={DOMAIN,genesis,incidentDigest,entryDigest,NetworkIncidentRegistry,auditNetworkIncidents};
