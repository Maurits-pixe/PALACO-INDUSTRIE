"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const challenge=require("./v239-quarantine-archive-challenge");
const DOMAIN="PALACO-INDUSTRIE/v240/durable-quarantine-challenge/1";
const LIMIT=10000;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x))deny("invalid archive identity");return x;}
function safeFile(f,existing){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f||fs.realpathSync.native(path.dirname(f))!==path.dirname(f))deny("unsafe registry path");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe registry file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}return f;
}
function binding(c){return hash([DOMAIN,"BINDING",challenge.responsePayload(c,"registry").toString("base64")]);}
function snapshot(db,archiveId){
 const rows=db.prepare("SELECT nonce,binding,state FROM v240_challenges ORDER BY nonce LIMIT 10001").all();
 if(rows.length>LIMIT)deny("challenge registry limit");
 const seen=new Set(),counts={ISSUED:0,PENDING:0,VERIFIED:0,REJECTED:0};
 for(const r of rows){
 digest(r.nonce);digest(r.binding);
 if(seen.has(r.nonce)||!Object.hasOwn(counts,r.state))deny("invalid challenge state");
 seen.add(r.nonce);counts[r.state]++;
 }
 return {anchor:hash([DOMAIN,"SNAPSHOT",archiveId,rows.map(r=>[r.nonce,r.binding,r.state])]),counts,total:rows.length};
}
function genesis(archiveId){return hash([DOMAIN,"SNAPSHOT",id(archiveId),[]]);}
function assertIdentity(db,archiveId){
 const rows=db.prepare("SELECT * FROM v240_identity LIMIT 2").all();
 if(rows.length!==1||rows[0].id!==1||rows[0].archive_id!==archiveId)deny("registry identity mismatch");
}
class DurableQuarantineChallengeRegistry{
 #db;#id;
 constructor(filename,archiveId){
 this.#id=id(archiveId);this.#db=new DatabaseSync(safeFile(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v240_identity(id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v240_challenges(nonce TEXT PRIMARY KEY NOT NULL,binding TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('ISSUED','PENDING','VERIFIED','REJECTED')));");}catch(e){this.#db.close();throw e;}
 }
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){
 if(pin!==genesis(this.#id))deny("invalid genesis");
 return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v240_identity").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v240_challenges").get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v240_identity VALUES(1,?)").run(this.#id);});
 }
 // Old issued sessions are never reconstructed from disk. PENDING means
 // verification did not durably finalize, not evidence of rejection.
 issue(...args){
 if(args[0]!==this.#id)deny("challenge archive mismatch");
 const s=challenge.createArchiveChallenge(...args),c=s.challenge,b=binding(c);
 this.#tx(()=>{assertIdentity(this.#db,this.#id);
 if(this.#db.prepare("SELECT COUNT(*) AS n FROM v240_challenges").get().n>=LIMIT)deny("challenge registry limit");
 this.#db.prepare("INSERT INTO v240_challenges VALUES(?,?,'ISSUED')").run(c.nonce,b);});
 const complete=responses=>{
 this.#tx(()=>{assertIdentity(this.#db,this.#id);
 if(this.#db.prepare("UPDATE v240_challenges SET state='PENDING' WHERE nonce=? AND binding=? AND state='ISSUED'").run(c.nonce,b).changes!==1)deny("challenge missing, altered or consumed");});
 let verified;
 try{verified=s.complete(responses);}catch(e){this.#finalize(c.nonce,b,"REJECTED");throw e;}
 this.#finalize(c.nonce,b,"VERIFIED");
 return Object.freeze({...verified,durableConsumptionRecorded:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 };
 return Object.freeze({challenge:c,complete});
 }
 #finalize(nonce,b,state){this.#tx(()=>{assertIdentity(this.#db,this.#id);
 if(this.#db.prepare("UPDATE v240_challenges SET state=? WHERE nonce=? AND binding=? AND state='PENDING'").run(state,nonce,b).changes!==1)deny("outcome continuity failure");});}
 status(c){assertIdentity(this.#db,this.#id);const b=binding(c);
 const r=this.#db.prepare("SELECT binding,state FROM v240_challenges WHERE nonce=?").get(c.nonce);
 if(!r||r.binding!==b)deny("challenge missing or altered");return r.state;}
 snapshot(){assertIdentity(this.#db,this.#id);const s=snapshot(this.#db,this.#id);return Object.freeze({digest:s.anchor,counts:Object.freeze(s.counts),total:s.total,authorization:"DENY",executionAllowed:false,releaseAllowed:false});}
}
// External snapshot anchors must be authenticated and fresh. This audit
// verifies stored state, not the original response bytes or signatures.
function auditChallengeRegistry(filename,archiveId,externalDigest){
 id(archiveId);digest(externalDigest);
 const db=new DatabaseSync(safeFile(filename,true),{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 assertIdentity(db,archiveId);const s=snapshot(db,archiveId);
 if(s.anchor!==externalDigest)deny("external challenge snapshot mismatch");
 db.exec("COMMIT");
 return Object.freeze({verdict:s.counts.ISSUED+s.counts.PENDING?"CHALLENGE_RECOVERY_REVIEW_REQUIRED":"ANCHORED_CHALLENGE_STATE_ONLY",digest:s.anchor,counts:Object.freeze(s.counts),total:s.total,historicalResponsesReverified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,DurableQuarantineChallengeRegistry,auditChallengeRegistry};
