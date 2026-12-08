"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {DatabaseSync}=require("node:sqlite");
const fs=require("node:fs"),path=require("node:path");
const DOMAIN="PALACO-INDUSTRIE/v295/constitutional-runtime-lease-ledger/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(pin){return hash([DOMAIN,"GENESIS",hex(pin)]);}
function eventDigest(seq,prior,nonce,binding,generation,head,state,resultDigest){return hash([DOMAIN,"EVENT",seq,prior,nonce,binding,generation,head,state,resultDigest]);}
function append(db,pin,nonce,binding,generation,head,state,resultDigest){
 const h=db.prepare("SELECT * FROM v295_head WHERE id=1").get();
 if(!h||h.roster!==pin||h.sequence>=20000)deny("lease ledger head missing or exhausted");
 const seq=h.sequence+1,d=eventDigest(seq,h.digest,nonce,binding,generation,head,state,resultDigest);
 db.prepare("INSERT INTO v295_events VALUES(?,?,?,?,?,?,?,?,?)").run(seq,h.digest,nonce,binding,generation,head,state,resultDigest,d);
 if(db.prepare("UPDATE v295_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(seq,d,h.sequence,h.digest).changes!==1)deny("lease ledger CAS failure");
}
function initialize(db,pin){
 db.exec("CREATE TABLE IF NOT EXISTS v295_head(id INTEGER PRIMARY KEY CHECK(id=1),roster TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v295_events(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,nonce TEXT NOT NULL,binding TEXT NOT NULL,generation INTEGER NOT NULL,head TEXT NOT NULL,state TEXT NOT NULL,result_digest TEXT,digest TEXT NOT NULL UNIQUE)");
 if(!db.prepare("SELECT id FROM v295_head WHERE id=1").get()){
 if(db.prepare("SELECT COUNT(*) AS n FROM v294_leases").get().n||db.prepare("SELECT COUNT(*) AS n FROM v295_events").get().n)deny("legacy lease migration requires review");
 db.prepare("INSERT INTO v295_head VALUES(1,?,0,?)").run(pin,genesis(pin));
 }
}
function replay(db,pin,externalHead,externalCount){
 const h=db.prepare("SELECT * FROM v295_head WHERE id=1").get();
 if(!h||h.roster!==pin||h.digest!==externalHead||h.sequence!==externalCount)deny("external lease head mismatch");
 if(!Number.isSafeInteger(externalCount)||externalCount<0||externalCount>20000)deny("invalid event count");
 let prior=genesis(pin),n=0,active=null;const states=new Map();
 for(const r of db.prepare("SELECT * FROM v295_events ORDER BY sequence").iterate()){
 n++;if(n>externalCount||r.sequence!==n||r.previous!==prior)deny("lease event continuity mismatch");
 hex(r.nonce);hex(r.binding);hex(r.head);
 if(!Number.isSafeInteger(r.generation)||r.generation<1||r.generation>1000)deny("invalid lease generation");
 const g=db.prepare("SELECT digest FROM v293_generations WHERE generation=?").get(r.generation);
 if(!g||g.digest!==r.head)deny("lease generation binding mismatch");
 const d=eventDigest(n,prior,r.nonce,r.binding,r.generation,r.head,r.state,r.result_digest);
 if(d!==r.digest)deny("lease event digest mismatch");
 if(r.state==="VERIFIED"?typeof r.result_digest!=="string"||!/^[a-f0-9]{64}$/.test(r.result_digest):r.result_digest!==null)deny("invalid lease result digest");
 const old=states.get(r.nonce);
 if(!old){if(r.state!=="PENDING"||active!==null)deny("invalid initial or overlapping lease state");active=r.nonce;}
 else if(old.state!=="PENDING"||!["VERIFIED","REJECTED"].includes(r.state)||old.binding!==r.binding||old.generation!==r.generation||old.head!==r.head)deny("invalid lease transition");
 if(old){if(active!==r.nonce)deny("lease overlap");active=null;}states.set(r.nonce,r);prior=d;
 }
 if(n!==externalCount||prior!==externalHead)deny("lease history incomplete");
 let count=0,pending=0;for(const r of db.prepare("SELECT * FROM v294_leases").iterate()){
 count++;const s=states.get(r.nonce);if(!s||s.binding!==r.binding||s.generation!==r.generation||s.head!==r.head||s.state!==r.state||s.result_digest!==r.result_digest)deny("lease materialized state mismatch");if(r.state==="PENDING")pending++;
 }
 if(count!==states.size||pending>1)deny("lease materialized history incomplete");
 return {eventsChecked:n,leasesChecked:count,pending,states};
}
function openRead(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe lease database path");
 const s=fs.lstatSync(filename);if(!s.isFile()||s.nlink!==1)deny("unsafe lease database");
 const db=new DatabaseSync(filename,{readOnly:true});db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");return db;
}
function audit(filename,pin,head,count){
 const db=openRead(filename);try{const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");const a=replay(db,pin,head,count);return Object.freeze({eventsChecked:a.eventsChecked,leasesChecked:a.leasesChecked,pending:a.pending,historicalResultsReverified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});}finally{db.close();}
}
function preflight(db,pin){const h=db.prepare("SELECT * FROM v295_head WHERE id=1").get();if(!h)deny("missing lease ledger");return replay(db,pin,h.digest,h.sequence);}
function recoveryPayload(r){
 if(!r||Object.keys(r).sort().join(",")!=="action,binding,generation,leaseCount,leaseHead,nonce,reviewerPin,roster,runtimeHead"||r.action!=="PROPOSE_ABANDON_PENDING_LEASE"||!Number.isSafeInteger(r.generation)||r.generation<1||r.generation>1000||!Number.isSafeInteger(r.leaseCount)||r.leaseCount<1||r.leaseCount>20000)deny("invalid recovery proposal");
 return Buffer.from(JSON.stringify([DOMAIN,r.action,hex(r.roster),hex(r.leaseHead),r.leaseCount,hex(r.reviewerPin),hex(r.nonce),hex(r.binding),r.generation,hex(r.runtimeHead)]));
}
function reviewerRoster(pins,forbidden){
 if(!Array.isArray(pins)||pins.length!==2||!Array.isArray(forbidden))deny("invalid recovery roster");
 const keys=new Map(),blocked=new Set(forbidden.map(hex)),rows=[];
 for(const p of pins){if(typeof p.id!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(p.id))deny("invalid reviewer identity");
 const k=createPublicKey(p.publicKeyPem),fp=createHash("sha256").update(k.export({type:"spki",format:"der"})).digest("hex");
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem||keys.has(p.id)||blocked.has(fp))deny("non-independent recovery reviewer");
 blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:1);return {keys,pin:hash([DOMAIN,"REVIEWERS",rows,[...new Set(forbidden)].sort()])};
}
function reviewerDigest(pins,forbidden){return reviewerRoster(pins,forbidden).pin;}
function verifyRecovery(filename,pin,head,count,proposal,pins,forbidden,reviewerPin){
 const p=structuredClone(proposal),r=p.record,bytes=recoveryPayload(r),keys=reviewerRoster(pins,forbidden);
 if(keys.pin!==reviewerPin||r.roster!==pin||r.leaseHead!==head||r.leaseCount!==count||r.reviewerPin!==reviewerPin)deny("recovery anchor mismatch");
 if(!Array.isArray(p.signatures)||p.signatures.length!==2)deny("two recovery signatures required");
 const seen=new Set();for(const s of p.signatures){if(!keys.keys.has(s.reviewerId)||seen.has(s.reviewerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid recovery signature");const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,bytes,keys.keys.get(s.reviewerId),b))deny("recovery signature mismatch");seen.add(s.reviewerId);}
 const db=openRead(filename);try{const a=replay(db,pin,head,count),s=a.states.get(r.nonce),h=db.prepare("SELECT * FROM v293_head WHERE id=1").get();
 if(!s||s.state!=="PENDING"||s.binding!==r.binding||s.generation!==r.generation||s.head!==r.runtimeHead||!h||h.roster!==pin||h.digest!==r.runtimeHead||h.generation!==r.generation)deny("recovery target not current pending lease");
 return Object.freeze({verdict:"SIGNED_LEASE_RECOVERY_PROPOSAL_ONLY",proposalId:hash([DOMAIN,bytes.toString("base64")]),reviewersChecked:2,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,initialize,preflight,append,audit,recoveryPayload,reviewerDigest,verifyRecovery};
