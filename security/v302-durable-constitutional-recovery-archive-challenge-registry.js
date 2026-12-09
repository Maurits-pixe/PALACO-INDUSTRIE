"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const challenge=require("./v301-constitutional-recovery-archive-challenge");
const quarantine=require("./v298-constitutional-recovery-conflict-quarantine");
const DOMAIN="PALACO-INDUSTRIE/v302/durable-constitutional-recovery-challenge/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(policy){return hash([DOMAIN,"GENESIS",hex(policy)]);}
function binding(c){return hash([DOMAIN,"BINDING",challenge.responsePayload(c,"registry").toString("base64")]);}
function event(n,prev,nonce,b,state,evidence){return hash([DOMAIN,"EVENT",n,prev,nonce,b,state,evidence]);}
function open(file,readOnly){
 if(typeof file!=="string"||!path.isAbsolute(file)||path.normalize(file)!==file||fs.realpathSync.native(path.dirname(file))!==path.dirname(file))deny("unsafe registry path");
 try{const s=fs.lstatSync(file);if(!s.isFile()||s.nlink!==1||s.isSymbolicLink())deny("unsafe registry file");}catch(e){if(readOnly||e.code!=="ENOENT")throw e;}
 const db=new DatabaseSync(file,{readOnly,timeout:3000});try{db.exec("PRAGMA trusted_schema=OFF; "+(readOnly?"PRAGMA query_only=ON;":"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"));return db;}catch(e){db.close();throw e;}
}
function current(db,policy){
 const h=db.prepare("SELECT * FROM v302_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].policy!==policy||!Number.isSafeInteger(h[0].sequence)||h[0].sequence<0||h[0].sequence>30000)deny("registry identity or head mismatch");
 hex(h[0].digest);return h[0];
}
function replay(db,policy,head,count){
 const h=current(db,policy);if(h.digest!==head||h.sequence!==count)deny("external challenge head mismatch");
 const states=new Map(),counts={ISSUED:0,PENDING:0,VERIFIED:0,REJECTED:0};
 let prev=genesis(policy),n=0;
 for(const r of db.prepare("SELECT * FROM v302_events ORDER BY sequence").iterate()){
 n++;if(n>count||r.sequence!==n||r.previous!==prev||typeof r.evidence!=="string"||Buffer.byteLength(r.evidence)>8192)deny("challenge event continuity mismatch");
 hex(r.nonce);hex(r.binding);
 const old=states.get(r.nonce);
 if(!old){if(r.state!=="ISSUED"||states.size>=10000)deny("invalid initial challenge state");
 const c=JSON.parse(r.evidence);if(c.policy!==policy||c.nonce!==r.nonce||binding(c)!==r.binding)deny("challenge evidence binding mismatch");}
 else if(old.binding!==r.binding||(r.state!=="VERIFIED"&&r.evidence!=="null")||!((old.state==="ISSUED"&&r.state==="PENDING")||(old.state==="PENDING"&&["VERIFIED","REJECTED"].includes(r.state))))deny("invalid challenge transition");
 if(r.state==="VERIFIED"){const proof=JSON.parse(r.evidence);if(!Array.isArray(proof)||proof.length!==2||proof.some(s=>!s||Object.keys(s).sort().join(",")!=="custodianId,signature"||typeof s.custodianId!=="string"||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))||proof[0].custodianId>=proof[1].custodianId)deny("invalid stored response evidence");}
 const d=event(n,prev,r.nonce,r.binding,r.state,r.evidence);if(d!==r.digest)deny("challenge event digest mismatch");
 states.set(r.nonce,r);prev=d;
 }
 if(n!==count||prev!==head)deny("challenge event history incomplete");
 let total=0;for(const r of db.prepare("SELECT * FROM v302_states").iterate()){
 const s=states.get(r.nonce);if(!s||s.binding!==r.binding||s.state!==r.state)deny("challenge materialized state mismatch");counts[r.state]++;total++;
 }
 if(total!==states.size)deny("challenge materialized history incomplete");
 return {counts,total};
}
function append(db,policy,c,b,state,evidence){
 const h=current(db,policy),n=h.sequence+1;if(n>30000)deny("event capacity exhausted");
 const d=event(n,h.digest,c.nonce,b,state,evidence);
 db.prepare("INSERT INTO v302_events VALUES(?,?,?,?,?,?,?)").run(n,h.digest,c.nonce,b,state,evidence,d);
 if(db.prepare("UPDATE v302_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,d,h.sequence,h.digest).changes!==1)deny("challenge head CAS failure");
}
class DurableRecoveryChallengeRegistry{
 #db;#policy;
 constructor(file,policy){this.#policy=hex(policy);this.#db=open(file,false);try{this.#db.exec("CREATE TABLE IF NOT EXISTS v302_head(id INTEGER PRIMARY KEY CHECK(id=1),policy TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v302_events(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,nonce TEXT NOT NULL,binding TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT NOT NULL,digest TEXT UNIQUE NOT NULL); CREATE TABLE IF NOT EXISTS v302_states(nonce TEXT PRIMARY KEY NOT NULL,binding TEXT NOT NULL,state TEXT NOT NULL CHECK(state IN ('ISSUED','PENDING','VERIFIED','REJECTED')));");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#policy))deny("invalid genesis");return this.#tx(()=>{for(const t of ["v302_head","v302_events","v302_states"])if(this.#db.prepare("SELECT COUNT(*) AS n FROM "+t).get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v302_head VALUES(1,?,0,?)").run(this.#policy,pin);});}
 head(){const h=current(this.#db,this.#policy);return Object.freeze({digest:h.digest,count:h.sequence,authorization:"DENY"});}
 issue(...args){
 if(quarantine.policy(args[0])!==this.#policy)deny("challenge policy mismatch");
 const s=challenge.createChallenge(...args),c=s.challenge,b=binding(c);
 this.#tx(()=>{const h=current(this.#db,this.#policy),v=replay(this.#db,this.#policy,h.digest,h.sequence);
 if(v.total>=10000||h.sequence+2*(v.counts.ISSUED)+v.counts.PENDING>29997)deny("challenge capacity exhausted");
 this.#db.prepare("INSERT INTO v302_states VALUES(?,?,'ISSUED')").run(c.nonce,b);append(this.#db,this.#policy,c,b,"ISSUED",JSON.stringify(c));});
 const transition=(from,to,evidence="null")=>this.#tx(()=>{const h=current(this.#db,this.#policy);replay(this.#db,this.#policy,h.digest,h.sequence);
 if(this.#db.prepare("UPDATE v302_states SET state=? WHERE nonce=? AND binding=? AND state=?").run(to,c.nonce,b,from).changes!==1)deny("challenge missing, altered or consumed");
 append(this.#db,this.#policy,c,b,to,evidence);});
 const complete=responses=>{
 transition("ISSUED","PENDING");let v;
 try{v=s.complete(responses);}catch(e){transition("PENDING","REJECTED");throw e;}
 transition("PENDING","VERIFIED",JSON.stringify(v.responseEvidence));return Object.freeze({...v,durableConsumptionRecorded:true,externalWriteAnchorAuthenticated:false});};
 return Object.freeze({challenge:c,complete});
 }
 status(c){const h=current(this.#db,this.#policy);replay(this.#db,this.#policy,h.digest,h.sequence);const r=this.#db.prepare("SELECT * FROM v302_states WHERE nonce=?").get(c.nonce);if(!r||r.binding!==binding(c))deny("challenge missing or altered");return r.state;}
}
function audit(file,policy,head,count,historical){
 const db=open(file,true);try{db.exec("BEGIN");const c=db.prepare("PRAGMA integrity_check").all();if(c.length!==1||c[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const v=replay(db,policy,head,count);if(historical!==undefined){if(typeof historical!=="function")deny("invalid historical audit");historical(db.prepare("SELECT sequence,nonce,state,evidence,digest FROM v302_events ORDER BY sequence").all());}return Object.freeze({verdict:v.counts.ISSUED+v.counts.PENDING?"CHALLENGE_RECOVERY_REVIEW_REQUIRED":"ANCHORED_CHALLENGE_HISTORY_ONLY",eventsChecked:count,counts:Object.freeze(v.counts),total:v.total,historicalResponsesReverified:false,historicalArtifactBytesReverified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,DurableRecoveryChallengeRegistry,audit};
