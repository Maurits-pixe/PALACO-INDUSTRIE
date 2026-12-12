"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const runtime=require("./v292-signed-constitutional-runtime-manifest");
const fs=require("node:fs"),path=require("node:path");
const lease=require("./v295-constitutional-runtime-lease-ledger");
const DOMAIN="PALACO-INDUSTRIE/v296/constitutional-recovery-proposal-registry/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(pin,reviewerPin){return hash([DOMAIN,"GENESIS",hex(pin),hex(reviewerPin)]);}
function open(file,readOnly){
 if(typeof file!=="string"||!path.isAbsolute(file)||path.normalize(file)!==file||fs.realpathSync.native(path.dirname(file))!==path.dirname(file))deny("unsafe proposal path");
 try{const s=fs.lstatSync(file);if(!s.isFile()||s.nlink!==1||s.isSymbolicLink())deny("unsafe proposal file");}catch(e){if(readOnly||e.code!=="ENOENT")throw e;}
 const db=new DatabaseSync(file,{readOnly,timeout:3000});db.exec("PRAGMA trusted_schema=OFF; "+(readOnly?"PRAGMA query_only=ON;":"PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;"));return db;
}
function proof(p,pins,forbidden,reviewerPin){
 if(lease.reviewerDigest(pins,forbidden)!==reviewerPin)deny("reviewer anchor mismatch");
 if(!p||Object.keys(p).sort().join(',')!=='record,signatures')deny('invalid recovery envelope');
 const bytes=lease.recoveryPayload(p.record),keys=new Map(pins.map(k=>[k.id,createPublicKey(k.publicKeyPem)]));
 if(!Array.isArray(p.signatures)||p.signatures.length!==2)deny("two recovery signatures required");
 const seen=new Set(),pairs=[];
 for(const s of p.signatures){
 if(!s||Object.keys(s).sort().join(',')!=='reviewerId,signature'||!keys.has(s.reviewerId)||seen.has(s.reviewerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid recovery signature");
 const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,bytes,keys.get(s.reviewerId),b))deny("historical recovery signature mismatch");
 seen.add(s.reviewerId);pairs.push([s.reviewerId,s.signature]);
 }
 pairs.sort((a,b)=>a[0]<b[0]?-1:1);
 return {id:hash([lease.DOMAIN,bytes.toString("base64")]),evidence:JSON.stringify({record:p.record,signatures:pairs.map(s=>({reviewerId:s[0],signature:s[1]}))})};
}
function entry(n,previous,id,evidence,count){return hash([DOMAIN,"ENTRY",n,previous,id,evidence,count]);}
function replay(db,pin,reviewerPin,head,count,pins,forbidden){
 hex(head);if(!Number.isSafeInteger(count)||count<0||count>1000)deny("invalid proposal count");
 const h=db.prepare("SELECT * FROM v296_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].roster!==pin||h[0].reviewers!==reviewerPin||h[0].sequence!==count||h[0].digest!==head)deny("external proposal head mismatch");
 let previous=genesis(pin,reviewerPin),n=0;const nonces=new Set(),positions=[previous];
 for(const row of db.prepare("SELECT * FROM v296_proposals ORDER BY sequence").iterate()){
 n++;if(n>count||row.sequence!==n||row.previous!==previous||Buffer.byteLength(row.evidence)>16384||!Number.isSafeInteger(row.lease_count)||row.lease_count<1||row.lease_count>20000)deny("proposal continuity mismatch");
 const p=JSON.parse(row.evidence),v=proof(p,pins,forbidden,reviewerPin);
 if(p.record.roster!==pin||p.record.reviewerPin!==reviewerPin||p.record.leaseCount!==row.lease_count||nonces.has(p.record.nonce)||row.nonce!==p.record.nonce||row.proposal_id!==v.id||row.evidence!==v.evidence)deny("proposal evidence mismatch");
 const d=entry(n,previous,v.id,v.evidence,row.lease_count);if(row.digest!==d)deny("proposal digest mismatch");
 nonces.add(row.nonce);previous=d;positions.push(d);
 }
 if(n!==count||previous!==head)deny("proposal history incomplete");
 return {n,positions,nonces};
}
class RecoveryProposalRegistry{
 #db;#pin;#reviewers;#file;
 constructor(file,pin,reviewerPin){this.#pin=hex(pin);this.#reviewers=hex(reviewerPin);this.#db=open(file,false);this.#file=file;
 try{this.#db.exec("CREATE TABLE IF NOT EXISTS v296_head(id INTEGER PRIMARY KEY CHECK(id=1),roster TEXT NOT NULL,reviewers TEXT NOT NULL,sequence INTEGER NOT NULL,digest TEXT NOT NULL); CREATE TABLE IF NOT EXISTS v296_proposals(sequence INTEGER PRIMARY KEY,previous TEXT NOT NULL,proposal_id TEXT UNIQUE NOT NULL,nonce TEXT UNIQUE NOT NULL,evidence TEXT NOT NULL,lease_count INTEGER NOT NULL,digest TEXT UNIQUE NOT NULL);");}catch(e){this.#db.close();throw e;}}
 close(){this.#db.close();}
 #tx(fn){this.#db.exec("BEGIN IMMEDIATE");try{const r=fn();this.#db.exec("COMMIT");return r;}catch(e){this.#db.exec("ROLLBACK");throw e;}}
 bootstrap(pin){if(pin!==genesis(this.#pin,this.#reviewers))deny("invalid genesis");return this.#tx(()=>{if(this.#db.prepare("SELECT COUNT(*) AS n FROM v296_head").get().n||this.#db.prepare("SELECT COUNT(*) AS n FROM v296_proposals").get().n)deny("already initialized");this.#db.prepare("INSERT INTO v296_head VALUES(1,?,?,0,?)").run(this.#pin,this.#reviewers,pin);});}
 register(leaseFile,leaseHead,leaseCount,proposal,pins,forbidden,head,count){
 if(fs.realpathSync.native(leaseFile)===fs.realpathSync.native(this.#file))deny("distinct registries required");
 const p=structuredClone(proposal),ps=structuredClone(pins),f=structuredClone(forbidden);
 const v=proof(p,ps,f,this.#reviewers);
 const checked=lease.verifyRecovery(leaseFile,this.#pin,leaseHead,leaseCount,p,ps,f,this.#reviewers);
 if(checked.proposalId!==v.id)deny("proposal identity mismatch");
 return this.#tx(()=>{
 const old=replay(this.#db,this.#pin,this.#reviewers,head,count,ps,f);
 if(old.nonces.has(p.record.nonce)||count>=1000)deny("duplicate or conflicting lease proposal");
 const n=count+1,d=entry(n,head,v.id,v.evidence,leaseCount);
 this.#db.prepare("INSERT INTO v296_proposals VALUES(?,?,?,?,?,?,?)").run(n,head,v.id,p.record.nonce,v.evidence,leaseCount,d);
 if(this.#db.prepare("UPDATE v296_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?").run(n,d,count,head).changes!==1)deny("proposal CAS failure");
 return Object.freeze({...checked,sequence:n,digest:d,proposalRecorded:true,atomicCrossRegistrySnapshot:false,externalAnchorIndependentlyAuthenticated:false});
 });}
}
function checkpointPayload(r){
 if(!r||Object.keys(r).sort().join(",")!=="leaseCount,leaseHead,proposalCount,proposalHead,reviewerPin,runtimeRoster,signerPin"||!Number.isSafeInteger(r.leaseCount)||r.leaseCount<0||r.leaseCount>20000||!Number.isSafeInteger(r.proposalCount)||r.proposalCount<0||r.proposalCount>1000)deny("invalid checkpoint");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",hex(r.runtimeRoster),hex(r.reviewerPin),hex(r.signerPin),r.leaseCount,hex(r.leaseHead),r.proposalCount,hex(r.proposalHead)]));
}
function checkpointRoster(pins,reviewerPins,runtimePins,forbidden){
 const blocked=new Set(forbidden),ids=new Set(),roleKeys=new Set();
 for(const p of [...reviewerPins,...runtimePins]){const fp=createHash("sha256").update(createPublicKey(p.publicKeyPem).export({type:"spki",format:"der"})).digest("hex");if(ids.has(p.id)||roleKeys.has(fp))deny("non-independent reviewer/runtime role");ids.add(p.id);roleKeys.add(fp);}
 ids.clear();
 for(const p of [...reviewerPins,...runtimePins]){ids.add(p.id);blocked.add(createHash("sha256").update(createPublicKey(p.publicKeyPem).export({type:"spki",format:"der"})).digest("hex"));}
 if(!Array.isArray(pins)||pins.some(p=>ids.has(p.id)))deny("checkpoint signer identity reused");
 return lease.reviewerDigest(pins,[...blocked]);
}
function auditAttested(proposalFile,leaseFile,pin,reviewerPin,pins,forbidden,runtimePins,signers,signerPin,checkpoint,runtimeForbidden=[]){
 const cp=structuredClone(checkpoint),r=cp.record,bytes=checkpointPayload(r);
 if(runtime.rosterDigest(runtimePins,runtimeForbidden)!==pin)deny("runtime roster anchor mismatch");
 if(r.runtimeRoster!==pin||r.reviewerPin!==reviewerPin||r.signerPin!==signerPin||checkpointRoster(signers,pins,runtimePins,[...new Set([...forbidden,...runtimeForbidden])])!==signerPin)deny("checkpoint policy mismatch");
 const keys=new Map(signers.map(p=>[p.id,createPublicKey(p.publicKeyPem)])),seen=new Set();
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two checkpoint signatures required");
 for(const s of cp.signatures){if(!s||Object.keys(s).sort().join(',')!=='signature,signerId'||!keys.has(s.signerId)||seen.has(s.signerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid checkpoint signature");const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,bytes,keys.get(s.signerId),b))deny("checkpoint signature mismatch");seen.add(s.signerId);}
 if(fs.realpathSync.native(proposalFile)===fs.realpathSync.native(leaseFile))deny("distinct registries required");
 const a=lease.audit(leaseFile,pin,r.leaseHead,r.leaseCount),db=open(proposalFile,true);
 try{db.exec("BEGIN");const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");const v=replay(db,pin,reviewerPin,r.proposalHead,r.proposalCount,pins,forbidden);
 return Object.freeze({...a,proposalsChecked:v.n,historicalRecoverySignaturesReverified:true,checkpointSignaturesChecked:2,historicalLeaseSnapshotsReplayed:false,atomicCrossRegistrySnapshot:false,externalCheckpointIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,genesis,RecoveryProposalRegistry,checkpointPayload,checkpointRoster,auditAttested};
