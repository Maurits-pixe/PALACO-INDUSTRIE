"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const witness=require("./v235-independent-recovery-checkpoint-witness");
const hist=require("./v233-historical-recovery-signature-audit");
const DOMAIN="PALACO-INDUSTRIE/v236/witness-quarantine/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(id,policy){if(typeof id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))deny("invalid archive identity");return hash([DOMAIN,"GENESIS",id,digest(policy)]);}
function safeFile(f,existing){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f||fs.realpathSync.native(path.dirname(f))!==path.dirname(f))deny("unsafe registry path");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe registry file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}return f;
}
function policyDigest(id,pins,epochs,forbidden,initialPin,witnessPin){
 if(witness.witnessRosterDigest(id,pins,epochs,forbidden)!==witnessPin||hist.rosterDigest(id,epochs.slice(0,1),forbidden)!==initialPin)deny("policy anchor mismatch");
 return hash([DOMAIN,"POLICY",id,hist.rosterDigest(id,epochs,forbidden),initialPin,witnessPin]);
}
function evidence(id,left,right,pins,epochs,forbidden,initialPin,witnessPin,leftTip,rightTip){
 const v=witness.compareWitnessViews(id,left,right,pins,epochs,forbidden,initialPin,witnessPin,leftTip,rightTip);
 if(v.verdict!=="WITNESS_SPLIT_VIEW_QUARANTINE_REQUIRED")deny("no authenticated split view");
 const sides=[[leftTip,left],[rightTip,right]].sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 const bytes=JSON.stringify(sides);
 if(Buffer.byteLength(bytes)>8000000)deny("incident evidence limit");
 return {id:v.incidentId,sequence:v.conflictSequence,bytes};
}
function replay(db,id,policy,head,count,pins,epochs,forbidden,initialPin,witnessPin){
 digest(head);if(!Number.isSafeInteger(count)||count<0||count>1000)deny("invalid incident count");
 const h=db.prepare("SELECT * FROM v236_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].archive_id!==id||h[0].policy!==policy||h[0].sequence!==count||h[0].digest!==head)deny("quarantine head mismatch");
 let previous=genesis(id,policy),n=0,total=0;const seen=new Set();
 for(const row of db.prepare("SELECT sequence,incident_id,conflict_sequence,previous_digest,digest,length(CAST(evidence AS BLOB)) AS bytes FROM v236_incidents ORDER BY sequence").iterate()){
 n++;total+=row.bytes;
 if(n>count||row.sequence!==n||row.previous_digest!==previous||seen.has(row.incident_id)||row.bytes>8000000||total>64000000)deny("incident continuity or budget failure");
 const stored=db.prepare("SELECT evidence FROM v236_incidents WHERE sequence=?").get(n).evidence;
 let sides;try{sides=JSON.parse(stored);}catch{deny("invalid incident evidence");}
 if(!Array.isArray(sides)||sides.length!==2||sides.some(s=>!Array.isArray(s)||s.length!==2)||typeof sides[0][0]!=="string"||typeof sides[1][0]!=="string"||sides[0][0]>=sides[1][0])deny("invalid evidence sides");
 const v=evidence(id,sides[0][1],sides[1][1],pins,epochs,forbidden,initialPin,witnessPin,sides[0][0],sides[1][0]);
 const next=hash([DOMAIN,"ENTRY",n,previous,v.id,v.sequence,hash(stored)]);
 if(v.bytes!==stored||v.id!==row.incident_id||v.sequence!==row.conflict_sequence||row.digest!==next)deny("incident evidence mismatch");
 seen.add(v.id);previous=next;
 }
 if(n!==count||previous!==head)deny("quarantine history incomplete");
 return Object.freeze({verdict:"ANCHORED_WITNESS_QUARANTINE_ONLY",incidentsChecked:n,evidenceBytes:total,digest:previous,historicalWitnessSignaturesReverified:true,sourceArchivesReverified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
class WitnessQuarantineRegistry{
 #db;#id;#policy;
 constructor(filename,id,policy){this.#id=id;this.#policy=policy;genesis(id,policy);
 this.#db=new DatabaseSync(safeFile(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v236_head(id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,policy TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v236_incidents(sequence INTEGER PRIMARY KEY,incident_id TEXT NOT NULL UNIQUE,conflict_sequence INTEGER NOT NULL,evidence TEXT NOT NULL,previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE);");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#id,this.#policy))deny("invalid genesis");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v236_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v236_incidents").get().n)deny("registry already initialized or orphaned");this.#db.prepare("INSERT INTO v236_head VALUES(1,?,?,0,?)").run(this.#id,this.#policy,pin);});}
 register(left,right,pins,epochs,forbidden,initialPin,witnessPin,leftTip,rightTip,head,count){
 const id=this.#id,policy=policyDigest(id,pins,epochs,forbidden,initialPin,witnessPin);
 if(policy!==this.#policy)deny("registry policy mismatch");
 const v=evidence(id,left,right,pins,epochs,forbidden,initialPin,witnessPin,leftTip,rightTip);
 return this.#tx(()=>{
 const audit=replay(this.#db,id,policy,head,count,pins,epochs,forbidden,initialPin,witnessPin);
 if(count>=1000||audit.evidenceBytes+Buffer.byteLength(v.bytes)>64000000)deny("registry budget exhausted");
 if(this.#db.prepare("SELECT incident_id FROM v236_incidents WHERE incident_id=?").get(v.id))deny("duplicate witness incident");
 const n=count+1,next=hash([DOMAIN,"ENTRY",n,head,v.id,v.sequence,hash(v.bytes)]);
 this.#db.prepare("INSERT INTO v236_incidents VALUES(?,?,?,?,?,?)").run(n,v.id,v.sequence,v.bytes,head,next);
 if(this.#db.prepare("UPDATE v236_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,next,count,head).changes!==1)deny("quarantine CAS conflict");
 return Object.freeze({verdict:"WITNESS_SPLIT_VIEW_INCIDENT_RECORDED_ONLY",incidentId:v.id,sequence:n,digest:next,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 });}
}
// All policy and terminal anchors must be independently authenticated.
// Stored witness tips are bound by the external quarantine chain head.
function auditQuarantine(filename,id,externalPolicy,head,count,pins,epochs,forbidden,initialPin,witnessPin){
 if(policyDigest(id,pins,epochs,forbidden,initialPin,witnessPin)!==externalPolicy)deny("external policy mismatch");
 const db=new DatabaseSync(safeFile(filename,true),{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const v=replay(db,id,externalPolicy,head,count,pins,epochs,forbidden,initialPin,witnessPin);db.exec("COMMIT");return v;
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,policyDigest,WitnessQuarantineRegistry,auditQuarantine};
