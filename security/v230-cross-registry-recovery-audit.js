"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,incidentDigest,entryDigest}=require("./v227-durable-network-incident-registry");
const DOMAIN="PALACO-INDUSTRIE/v230/cross-registry-audit/1";
const HEX=/^[a-f0-9]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function digest(v){if(typeof v!=="string"||!HEX.test(v))deny("invalid digest");return v;}
function safeFile(f){
 if(typeof f!=="string"||!path.isAbsolute(f)||fs.realpathSync.native(f)!==f)deny("noncanonical archive path");
 const st=fs.lstatSync(f);if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)deny("unsafe archive file");
 return f;
}
function integrity(db){const rows=db.prepare("PRAGMA integrity_check").all();if(rows.length!==1||rows[0].integrity_check!=="ok")deny("SQLite integrity failure");}
function bounded(db,sql){const rows=db.prepare(sql+" LIMIT 10001").all();if(rows.length>10000)deny("audit row limit");return rows;}
function hash(v){return createHash("sha256").update(JSON.stringify(v)).digest("hex");}
// Only audit frozen, quiescent archives. Two independent SQLite snapshots
// cannot establish a single atomic cross-file instant under concurrent writes.
// Anchors must be independently authenticated by the caller.
function auditCrossRegistry(challengeFile,incidentFile,archiveId,externalHead,externalCount,externalChallengeDigest){
 digest(externalHead);digest(externalChallengeDigest);
 if(!Number.isSafeInteger(externalCount)||externalCount<0||externalCount>10000)deny("invalid incident count");
 const cf=safeFile(challengeFile),inf=safeFile(incidentFile);
 if(cf===inf)deny("separate archives required");
 const a=new DatabaseSync(cf,{readOnly:true,timeout:3000});let b;
 try{
 b=new DatabaseSync(inf,{readOnly:true,timeout:3000});
 for(const db of [a,b]){db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");integrity(db);}
 const challenges=bounded(a,"SELECT nonce,binding,state FROM v222_challenges ORDER BY nonce");
 const outcomes=bounded(a,"SELECT nonce,binding,outcome FROM v229_outcomes ORDER BY nonce");
 const anchor=hash([DOMAIN,"CHALLENGE_SNAPSHOT",archiveId,challenges.map(x=>[x.nonce,x.binding,x.state]),outcomes.map(x=>[x.nonce,x.binding,x.outcome])]);
 if(anchor!==externalChallengeDigest)deny("external challenge snapshot mismatch");
 const cm=new Map(),om=new Map(),im=new Map();
 for(const x of challenges){digest(x.nonce);digest(x.binding);if(cm.has(x.nonce)||!["ISSUED","CONSUMED"].includes(x.state))deny("invalid challenge row");cm.set(x.nonce,x);}
 for(const x of outcomes){digest(x.nonce);digest(x.binding);const c=cm.get(x.nonce);if(om.has(x.nonce)||!c||c.state!=="CONSUMED"||c.binding!==x.binding||!["PENDING","VERIFIED","REJECTED"].includes(x.outcome))deny("orphaned or inconsistent outcome");om.set(x.nonce,x);}
 const heads=b.prepare("SELECT * FROM v227_head LIMIT 2").all();
 if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||heads[0].sequence!==externalCount||heads[0].digest!==externalHead)deny("incident head mismatch");
 let prior=genesis(archiveId),count=0;
 for(const x of b.prepare("SELECT * FROM v227_incidents ORDER BY sequence").iterate()){
 count++;const o=om.get(x.nonce);
 if(count>externalCount||x.sequence!==count||x.previous_digest!==prior||im.has(x.nonce)||!o||o.outcome!=="REJECTED"||o.binding!==x.challenge_binding)deny("incident without matching rejection");
 const d=incidentDigest(archiveId,x.nonce,x.challenge_binding,x.code),next=entryDigest(count,prior,d);
 if(x.incident_digest!==d||x.digest!==next)deny("incident chain mismatch");
 im.set(x.nonce,x);prior=next;
 }
 if(count!==externalCount||prior!==externalHead)deny("incomplete incident chain");
 const unresolved=[];
 for(const x of challenges){const o=om.get(x.nonce);
 const reason=x.state==="ISSUED"?"ISSUED_UNRESOLVED":!o?"MISSING_OUTCOME":o.outcome==="PENDING"?"PENDING_OUTCOME":o.outcome==="REJECTED"&&!im.has(x.nonce)?"REJECTED_WITHOUT_INCIDENT":null;
 if(reason)unresolved.push(Object.freeze({nonce:x.nonce,binding:x.binding,reason}));
 }
 a.exec("COMMIT");b.exec("COMMIT");
 return Object.freeze({verdict:unresolved.length?"CROSS_REGISTRY_RECOVERY_REQUIRED":"CROSS_REGISTRY_SNAPSHOT_CONSISTENT_ONLY",challengeDigest:anchor,incidentsChecked:count,challengesChecked:challenges.length,unresolved:Object.freeze(unresolved),authorization:"DENY",releaseAllowed:false});
 }finally{try{if(b)b.close();}finally{a.close();}}
}
module.exports={DOMAIN,auditCrossRegistry};
