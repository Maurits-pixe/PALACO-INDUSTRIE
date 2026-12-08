"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyRecoveryPlan,recoveryPayload}=require("./v231-independent-signed-recovery-plan");
const DOMAIN="PALACO-INDUSTRIE/v232/recovery-proposal-registry/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(id){if(typeof id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))deny("invalid archive identity");return hash([DOMAIN,"GENESIS",id]);}
function safeFile(f,existing){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f||fs.realpathSync.native(path.dirname(f))!==path.dirname(f))deny("unsafe registry path");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe registry file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}return f;
}
function entry(sequence,prior,proposalId,evidenceDigest){return hash([DOMAIN,"ENTRY",sequence,digest(prior),digest(proposalId),digest(evidenceDigest)]);}
function evidence(plan){
 const r=plan.record;
 const payload=recoveryPayload(r);
 const signatures=plan.signatures.map(s=>[s.reviewerId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return JSON.stringify([payload.toString("base64"),signatures]);
}
function evidenceHash(bytes){return createHash("sha256").update(bytes,"utf8").digest("hex");}
function replay(db,id,head,count){
 digest(head);if(!Number.isSafeInteger(count)||count<0||count>10000)deny("invalid proposal count");
 const h=db.prepare("SELECT * FROM v232_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].archive_id!==id||h[0].sequence!==count||h[0].digest!==head)deny("proposal head mismatch");
 let previous=genesis(id),n=0;const seen=new Set();
 for(const row of db.prepare("SELECT * FROM v232_proposals ORDER BY sequence").iterate()){
 n++;
 if(n>count||row.sequence!==n||row.previous_digest!==previous||seen.has(row.proposal_id)||typeof row.evidence!=="string"||row.evidence.length>8192)deny("proposal continuity mismatch");
 let parsed;try{parsed=JSON.parse(row.evidence);}catch{deny("invalid proposal evidence");}
 if(!Array.isArray(parsed)||parsed.length!==2||typeof parsed[0]!=="string"||!Array.isArray(parsed[1])||parsed[1].length!==2||JSON.stringify(parsed)!==row.evidence)deny("invalid proposal evidence");
 const payload=Buffer.from(parsed[0],"base64");
 if(payload.toString("base64")!==parsed[0]||createHash("sha256").update(payload).digest("hex")!==row.proposal_id)deny("proposal identity mismatch");
 const ed=evidenceHash(row.evidence),next=entry(n,previous,row.proposal_id,ed);
 if(row.evidence_digest!==ed||row.digest!==next)deny("proposal digest mismatch");
 seen.add(row.proposal_id);previous=next;
 }
 if(n!==count||previous!==head)deny("proposal history incomplete");
 return Object.freeze({verdict:"ANCHORED_PROPOSAL_HISTORY_ONLY",proposalsChecked:n,digest:previous,historicalSignaturesReverified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
class RecoveryProposalRegistry{
 #db;#id;
 constructor(filename,archiveId){
 this.#id=archiveId;genesis(archiveId);
 this.#db=new DatabaseSync(safeFile(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v232_head(id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v232_proposals(sequence INTEGER PRIMARY KEY,proposal_id TEXT NOT NULL UNIQUE,evidence TEXT NOT NULL,evidence_digest TEXT NOT NULL,previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE);");}catch(e){this.#db.close();throw e;}
 }
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#id))deny("invalid genesis");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v232_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v232_proposals").get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v232_head VALUES(1,?,0,?)").run(this.#id,pin);});}
 // Verification applies to frozen source snapshots, not live mutable databases.
 // Historical audit binds stored evidence to an external tip, not historical key trust.
 register(challengeFile,incidentFile,incidentHead,incidentCount,challengeDigest,plan,pins,forbidden,externalHead,externalCount){
 const verified=verifyRecoveryPlan(challengeFile,incidentFile,this.#id,incidentHead,incidentCount,challengeDigest,plan,pins,forbidden);
 const bytes=evidence(plan),ed=evidenceHash(bytes);
 if(bytes.length>8192)deny("proposal evidence limit");
 return this.#tx(()=>{
 replay(this.#db,this.#id,externalHead,externalCount);
 if(externalCount>=10000)deny("proposal limit");
 if(this.#db.prepare("SELECT proposal_id FROM v232_proposals WHERE proposal_id=?").get(verified.proposalId))deny("duplicate proposal replay");
 const n=externalCount+1,next=entry(n,externalHead,verified.proposalId,ed);
 this.#db.prepare("INSERT INTO v232_proposals VALUES(?,?,?,?,?,?)").run(n,verified.proposalId,bytes,ed,externalHead,next);
 if(this.#db.prepare("UPDATE v232_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,next,externalCount,externalHead).changes!==1)deny("proposal CAS conflict");
 return Object.freeze({verdict:"SIGNED_PROPOSAL_REGISTERED_ONLY",sequence:n,proposalId:verified.proposalId,digest:next,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 });
 }
}
function auditRecoveryProposals(filename,id,head,count){
 const db=new DatabaseSync(safeFile(filename,true),{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const result=replay(db,id,head,count);db.exec("COMMIT");return result;
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,RecoveryProposalRegistry,auditRecoveryProposals};
