"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const challenge=require("./v239-quarantine-archive-challenge");
const custody=require("./v238-independent-quarantine-custody");
const DOMAIN="PALACO-INDUSTRIE/v241/challenge-event-ledger/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(id){if(typeof id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(id))deny("invalid archive identity");return hash([DOMAIN,"GENESIS",id]);}
function file(f,existing){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f||fs.realpathSync.native(path.dirname(f))!==path.dirname(f))deny("unsafe ledger path");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe ledger file");}catch(e){if(existing||e.code!=="ENOENT")throw e;}return f;
}
function identity(db,id){const h=db.prepare("SELECT * FROM v241_head LIMIT 2").all();if(h.length!==1||h[0].id!==1||h[0].archive_id!==id)deny("ledger identity mismatch");return h[0];}
function binding(c){return hash([DOMAIN,"CHALLENGE",challenge.responsePayload(c,"ledger").toString("base64")]);}
function entry(n,prior,nonce,state,evidence){return hash([DOMAIN,"EVENT",n,digest(prior),digest(nonce),state,evidence]);}
function add(db,id,c,state,evidence){
 const h=identity(db,id),n=h.sequence+1;
 if(n>30000||Buffer.byteLength(evidence)>8192)deny("event budget exceeded");
 const next=entry(n,h.digest,c.nonce,state,evidence);
 db.prepare("INSERT INTO v241_events VALUES(?,?,?,?,?,?)").run(n,c.nonce,state,evidence,h.digest,next);
 if(db.prepare("UPDATE v241_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,next,h.sequence,h.digest).changes!==1)deny("ledger CAS conflict");
}
function signatures(c,proof,pins){
 if(!Array.isArray(proof)||proof.length!==2||!Array.isArray(pins)||pins.length!==2)deny("two response signatures required");
 const keys=new Map(pins.map(p=>[p.id,createPublicKey(p.publicKeyPem)])),seen=new Set();
 for(const s of proof){
 if(!Array.isArray(s)||s.length!==2||!keys.has(s[0])||seen.has(s[0])||typeof s[1]!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s[1]))deny("invalid historical signer");
 const b=Buffer.from(s[1],"base64");
 if(b.length!==64||b.toString("base64")!==s[1]||!verify(null,challenge.responsePayload(c,s[0]),keys.get(s[0]),b))deny("historical response signature mismatch");
 seen.add(s[0]);
 }
}
// Separate v241 registry: legacy v240 rows cannot be promoted without evidence.
// Policy is independently supplied, fixed for this ledger. No archive bytes retained.
class ChallengeEventLedger{
 #db;#id;
 constructor(filename,id){this.#id=id;genesis(id);this.#db=new DatabaseSync(file(filename,false),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v241_head(id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v241_events(sequence INTEGER PRIMARY KEY,nonce TEXT NOT NULL,state TEXT NOT NULL,evidence TEXT NOT NULL,previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE); CREATE TABLE IF NOT EXISTS v241_states(nonce TEXT PRIMARY KEY,binding TEXT NOT NULL,state TEXT NOT NULL);");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const v=fn();this.#db.exec("COMMIT");return v;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#id))deny("invalid genesis");return this.#tx(()=>{for(const t of ["v241_head","v241_events","v241_states"])if(this.#db.prepare("SELECT COUNT(*) AS n FROM "+t).get().n)deny("already initialized or orphaned");this.#db.prepare("INSERT INTO v241_head VALUES(1,?,0,?)").run(this.#id,pin);});}
 issue(...args){
 if(args[0]!==this.#id)deny("archive mismatch");
 const s=challenge.createArchiveChallenge(...args),c=s.challenge,b=binding(c);
 this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v241_states").get().n>=10000)deny("challenge limit");this.#db.prepare("INSERT INTO v241_states VALUES(?,?,'ISSUED')").run(c.nonce,b);add(this.#db,this.#id,c,"ISSUED",JSON.stringify(c));});
 const advance=(from,to,evidence)=>this.#tx(()=>{if(this.#db.prepare("UPDATE v241_states SET state=? WHERE nonce=? AND binding=? AND state=?").run(to,c.nonce,b,from).changes!==1)deny("challenge missing, altered or consumed");add(this.#db,this.#id,c,to,evidence);});
 const complete=responses=>{
 advance("ISSUED","PENDING","null");
 let result,proof;
 try{
 // Snapshot signature fields before verification, use the same copied records.
 if(!Array.isArray(responses)||responses.length!==2)deny("two custody responses required");
 const copies=responses.map(r=>{const descriptors=Object.getOwnPropertyDescriptors(r);if(Reflect.ownKeys(descriptors).length!==3||!["custodianId","signature","artifact"].every(k=>descriptors[k]&&"value" in descriptors[k]))deny("invalid response fields");return {custodianId:descriptors.custodianId.value,signature:descriptors.signature.value,artifact:descriptors.artifact.value};});
 result=s.complete(copies);
 proof=JSON.stringify(copies.map(r=>[r.custodianId,r.signature]).sort((a,b)=>a[0]<b[0]?-1:1));
 }catch(e){advance("PENDING","REJECTED","null");throw e;}
 advance("PENDING","VERIFIED",proof);
 return Object.freeze({...result,durableConsumptionRecorded:true,responseSignaturesRecorded:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 };
 return Object.freeze({challenge:c,complete});
 }
 head(){const h=identity(this.#db,this.#id);return Object.freeze({digest:h.digest,count:h.sequence,authorization:"DENY",releaseAllowed:false});}
}
function auditLedger(filename,id,head,count,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin, historical){
 digest(head);if(!Number.isSafeInteger(count)||count<0||count>30000)deny("invalid event count");
 if(custody.custodianRosterDigest(id,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin)!==custodianPin)deny("custodian anchor mismatch");
 const db=new DatabaseSync(file(filename,true),{readOnly:true,timeout:3000});
 try{db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const h=identity(db,id);if(h.sequence!==count||h.digest!==head)deny("external ledger head mismatch");
 let n=0,prior=genesis(id),checked=0;const states=new Map();
 const issued=[],prefixes=[genesis(id)];
 for(const r of db.prepare("SELECT * FROM v241_events ORDER BY sequence").iterate()){
 n++;if(n>count||r.sequence!==n||r.previous_digest!==prior||typeof r.evidence!=="string"||Buffer.byteLength(r.evidence)>8192)deny("event continuity mismatch");
 const next=entry(n,prior,r.nonce,r.state,r.evidence);if(next!==r.digest)deny("event digest mismatch");
 let e;try{e=JSON.parse(r.evidence);}catch{deny("invalid event evidence");}
 if(JSON.stringify(e)!==r.evidence)deny("noncanonical event evidence");
 const old=states.get(r.nonce);
 if(r.state==="ISSUED"){
 if(old||e.nonce!==r.nonce||e.archiveId!==id||e.custodianPin!==custodianPin||states.size>=10000)deny("invalid issued event");
 states.set(r.nonce,{c:e,b:binding(e),state:r.state});
 issued.push(Object.freeze({...e}));
 }else{
 if(!old||!((old.state==="ISSUED"&&r.state==="PENDING")||(old.state==="PENDING"&&["VERIFIED","REJECTED"].includes(r.state))))deny("illegal state transition");
 if(r.state==="VERIFIED"){signatures(old.c,e,custodians);checked+=2;}else if(e!==null)deny("unexpected event evidence");
 old.state=r.state;
 }
 prior=next;prefixes.push(next);
 }
 if(n!==count||prior!==head)deny("event history incomplete");
 let rows=0,unresolved=0;
 for(const r of db.prepare("SELECT * FROM v241_states").iterate()){rows++;const s=states.get(r.nonce);if(!s||s.b!==r.binding||s.state!==r.state)deny("materialized state mismatch");if(["ISSUED","PENDING"].includes(s.state))unresolved++;}
 if(rows!==states.size)deny("materialized state incomplete");
 if(historical!==undefined){if(typeof historical!=="function")deny("invalid historical audit callback");historical(Object.freeze(issued),Object.freeze(prefixes));}
 db.exec("COMMIT");
 return Object.freeze({verdict:unresolved?"CHALLENGE_LEDGER_REVIEW_REQUIRED":"ANCHORED_CHALLENGE_EVENTS_ONLY",eventsChecked:n,signaturesChecked:checked,unresolved,historicalArtifactBytesReverified:false,historicalCustodyChainsReverified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,ChallengeEventLedger,auditLedger};
