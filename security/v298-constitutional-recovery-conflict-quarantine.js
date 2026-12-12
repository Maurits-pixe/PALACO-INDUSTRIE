"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const history=require("./v297-historical-constitutional-recovery-proposal-replay");
const proposals=require("./v296-durable-constitutional-recovery-proposal-registry");
const signed=require("./v292-signed-constitutional-runtime-manifest");
const lease=require("./v295-constitutional-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v298/constitutional-recovery-conflict-quarantine/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function policy(p){
 if(signed.rosterDigest(p.runtimePins,p.runtimeForbidden)!==p.pin||lease.reviewerDigest(p.reviewers,p.forbidden)!==p.reviewerPin||proposals.checkpointRoster(p.signers,p.reviewers,p.runtimePins,[...new Set([...p.forbidden,...p.runtimeForbidden])])!==p.signerPin)deny("quarantine policy mismatch");
 const roles=[...p.runtimePins,...p.reviewers,...p.signers],ids=new Set(),keys=new Set();
 for(const r of roles){const fp=createHash("sha256").update(createPublicKey(r.publicKeyPem).export({type:"spki",format:"der"})).digest("hex");if(ids.has(r.id)||keys.has(fp))deny("non-independent quarantine role");ids.add(r.id);keys.add(fp);}
 return hash([DOMAIN,"POLICY",p.pin,p.reviewerPin,p.signerPin]);
}
function genesis(pin){return hash([DOMAIN,"GENESIS",hex(pin)]);}
function compare(p,left,right,leftTip,rightTip){
 p=structuredClone(p);left=structuredClone(left);right=structuredClone(right);
 const policyPin=policy(p);
 history.verifyChain(left,p.pin,p.reviewerPin,p.signerPin,p.signers,leftTip);
 history.verifyChain(right,p.pin,p.reviewerPin,p.signerPin,p.signers,rightTip);
 let sequence=null,incidentId=null;
 for(let i=0;i<Math.min(left.length,right.length);i++){
 const a=history.payload(left[i].record).toString("base64"),b=history.payload(right[i].record).toString("base64");
 if(a!==b){sequence=i+1;incidentId=hash([DOMAIN,"CONFLICT",policyPin,sequence,[hash(a),hash(b)].sort()]);break;}
 }
 return Object.freeze({verdict:sequence===null?"RECOVERY_CHECKPOINT_PREFIX_COMPATIBLE_ONLY":"RECOVERY_CHECKPOINT_QUARANTINE_REQUIRED",sequence,incidentId,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function evidence(p,left,right,leftTip,rightTip){
 const v=compare(p,left,right,leftTip,rightTip);
 if(v.sequence===null)deny("no signed checkpoint conflict");
 const bytes=JSON.stringify([[leftTip,left],[rightTip,right]].sort((a,b)=>a[0]<b[0]?-1:1));
 if(Buffer.byteLength(bytes)>8000000)deny("incident evidence limit");
 return {...v,bytes};
}
function open(file,readOnly){
 if(typeof file!=="string"||!path.isAbsolute(file)||path.normalize(file)!==file||fs.realpathSync.native(path.dirname(file))!==path.dirname(file))deny("unsafe quarantine path");
 try{const s=fs.lstatSync(file);if(!s.isFile()||s.nlink!==1||s.isSymbolicLink())deny("unsafe quarantine file");}catch(e){if(readOnly||e.code!=="ENOENT")throw e;}
 const db=new DatabaseSync(file,{readOnly,timeout:3000});db.exec("PRAGMA trusted_schema=OFF; "+(readOnly?"PRAGMA query_only=ON;":"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"));return db;
}
function replay(db,p,pin,head,count){
 if(policy(p)!==pin)deny("quarantine policy mismatch");
 hex(head);if(!Number.isSafeInteger(count)||count<0||count>1000)deny("invalid incident count");
 const h=db.prepare("SELECT * FROM v298_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].policy!==pin||h[0].sequence!==count||h[0].digest!==head)deny("external quarantine head mismatch");
 let previous=genesis(pin),n=0,total=0;const seen=new Set(),prefixes=[previous];
 for(const r of db.prepare("SELECT * FROM v298_incidents ORDER BY sequence").iterate()){
 n++;total+=Buffer.byteLength(r.evidence);
 if(n>count||r.sequence!==n||r.previous!==previous||total>64000000||Buffer.byteLength(r.evidence)>8000000)deny("quarantine continuity or budget failure");
 const a=JSON.parse(r.evidence);
 if(!Array.isArray(a)||a.length!==2||a.some(x=>!Array.isArray(x)||x.length!==2)||a[0][0]>=a[1][0])deny("invalid conflict evidence");
 const v=evidence(p,a[0][1],a[1][1],a[0][0],a[1][0]),d=hash([DOMAIN,"ENTRY",n,previous,v.incidentId,v.sequence,hash(v.bytes)]);
 if(v.bytes!==r.evidence||v.incidentId!==r.incident_id||v.sequence!==r.conflict_sequence||d!==r.digest||seen.has(v.incidentId))deny("quarantine evidence mismatch");
 seen.add(v.incidentId);previous=d;prefixes.push(d);
 }
 if(n!==count||previous!==head)deny("quarantine history incomplete");
 return {n,total,seen,prefixes};
}
class RecoveryQuarantineRegistry{
 #db;#pin;
 constructor(file,pin){this.#pin=hex(pin);this.#db=open(file,false);try{this.#db.exec("CREATE TABLE IF NOT EXISTS v298_head(id INTEGER PRIMARY KEY CHECK(id=1),policy TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v298_incidents(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,incident_id TEXT UNIQUE NOT NULL,conflict_sequence INTEGER NOT NULL,evidence TEXT NOT NULL,digest TEXT UNIQUE NOT NULL);");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#pin))deny("invalid genesis");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v298_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v298_incidents").get().n)deny("already initialized");this.#db.prepare("INSERT INTO v298_head VALUES(1,?,0,?)").run(this.#pin,pin);});}
 register(p,left,right,leftTip,rightTip,head,count){
 const q=structuredClone(p),v=evidence(q,structuredClone(left),structuredClone(right),leftTip,rightTip);
 return this.#tx(()=>{const old=replay(this.#db,q,this.#pin,head,count);
 if(old.seen.has(v.incidentId))deny("duplicate conflict incident");
 if(count>=1000||old.total+Buffer.byteLength(v.bytes)>64000000)deny("quarantine capacity exhausted");
 const n=count+1,d=hash([DOMAIN,"ENTRY",n,head,v.incidentId,v.sequence,hash(v.bytes)]);
 this.#db.prepare("INSERT INTO v298_incidents VALUES(?,?,?,?,?,?)").run(n,head,v.incidentId,v.sequence,v.bytes,d);
 if(this.#db.prepare("UPDATE v298_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,d,count,head).changes!==1)deny("quarantine CAS failure");
 return Object.freeze({incidentId:v.incidentId,sequence:n,digest:d,incidentPersisted:true,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});});}
}
function audit(file,p,pin,head,count,historical){
 const db=open(file,true);try{db.exec("BEGIN");const c=db.prepare("PRAGMA integrity_check").all();if(c.length!==1||c[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const v=replay(db,p,pin,head,count);if(historical!==undefined){if(typeof historical!=="function")deny("invalid historical audit");historical(Object.freeze(v.prefixes));}return Object.freeze({incidentsChecked:v.n,historicalSignaturesReverified:true,externalAnchorIndependentlyAuthenticated:false,recoveryBlocked:v.n>0,authorization:"DENY",executionAllowed:false,releaseAllowed:false});}finally{db.close();}
}
function auditUnconflictedHistory(file,p,pin,head,count,...args){
 if(args.length!==12||args[2]!==p.pin||args[3]!==p.reviewerPin||args[8]!==p.signerPin)deny("historical quarantine policy mismatch");
 if([args[0],args[1]].some(f=>fs.realpathSync.native(f)===fs.realpathSync.native(file)))deny("distinct quarantine registry required");
 const a=audit(file,p,pin,head,count);
 if(a.recoveryBlocked)deny("recovery checkpoint quarantine active");
 const result=history.auditHistory(...args);
 audit(file,p,pin,head,count);
 return Object.freeze({...result,quarantineChecked:true,atomicCrossRegistrySnapshot:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,policy,genesis,compare,RecoveryQuarantineRegistry,audit,auditUnconflictedHistory};
