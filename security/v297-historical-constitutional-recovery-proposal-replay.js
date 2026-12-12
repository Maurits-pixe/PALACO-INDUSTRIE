"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const lease=require("./v295-constitutional-runtime-lease-ledger");
const proposals=require("./v296-durable-constitutional-recovery-proposal-registry");
const signed=require("./v292-signed-constitutional-runtime-manifest");
const DOMAIN="PALACO-INDUSTRIE/v297/historical-constitutional-recovery-proposal/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function genesis(pin,reviewerPin,signerPin){return hash([DOMAIN,"GENESIS",hex(pin),hex(reviewerPin),hex(signerPin)]);}
function payload(r){if(!r||Object.keys(r).sort().join(",")!=="checkpoint,previous,sequence"||!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000)deny("invalid historical checkpoint");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",r.sequence,hex(r.previous),proposals.checkpointPayload(r.checkpoint).toString("base64")]));}
function checkpointDigest(cp){return hash([DOMAIN,"SIGNED",payload(cp.record).toString("base64"),cp.signatures.map(s=>[s.signerId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);}
function verifyChain(chain,pin,reviewerPin,signerPin,signers,terminal){
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000)deny("invalid checkpoint chain");
 const keys=new Map(signers.map(p=>[p.id,createPublicKey(p.publicKeyPem)]));
 if(new Set([...keys.values()].map(k=>k.export({type:"spki",format:"der"}).toString("hex"))).size!==2||[...keys.values()].some(k=>k.asymmetricKeyType!=="ed25519"))deny("non-independent checkpoint keys");
 if(keys.size!==2)deny("two checkpoint keys required");
 let prev=genesis(pin,reviewerPin,signerPin),old=null;const records=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];if(!cp||Object.keys(cp).sort().join(',')!=='record,signatures')deny('invalid historical checkpoint envelope');const r=cp.record,c=r.checkpoint,b=payload(r);
 if(r.sequence!==i+1||r.previous!==prev||c.runtimeRoster!==pin||c.reviewerPin!==reviewerPin||c.signerPin!==signerPin)deny("checkpoint succession mismatch");
 if(old&&(c.leaseCount<old.leaseCount||c.proposalCount<old.proposalCount||(c.leaseCount===old.leaseCount&&c.leaseHead!==old.leaseHead)||(c.proposalCount===old.proposalCount&&c.proposalHead!==old.proposalHead)))deny("checkpoint rollback or conflict");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two checkpoint signatures required");
 const seen=new Set();for(const s of cp.signatures){if(!s||Object.keys(s).sort().join(',')!=='signature,signerId'||!keys.has(s.signerId)||seen.has(s.signerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid checkpoint signature");const sig=Buffer.from(s.signature,"base64");if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,b,keys.get(s.signerId),sig))deny("checkpoint signature mismatch");seen.add(s.signerId);}
 prev=checkpointDigest(cp);old=c;records.push(c);
 }
 if(prev!==terminal)deny("checkpoint terminal mismatch");return records;
}
function open(file){
 if(typeof file!=="string"||!path.isAbsolute(file)||fs.realpathSync.native(file)!==file)deny("unsafe historical registry path");
 const s=fs.lstatSync(file);if(!s.isFile()||s.nlink!==1)deny("unsafe historical registry file");
 const db=new DatabaseSync(file,{readOnly:true});db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");return db;
}
// Both databases must be frozen by the caller for the duration of this audit.
// Prefix checks authenticate historical logical states, not historical wall-clock time.
function auditHistory(proposalFile,leaseFile,pin,reviewerPin,pins,forbidden,runtimeGate,signers,signerPin,chain,terminal,latestCheckpoint){
 const g=structuredClone(runtimeGate);
 chain=structuredClone(chain);latestCheckpoint=structuredClone(latestCheckpoint);pins=structuredClone(pins);forbidden=structuredClone(forbidden);signers=structuredClone(signers);
 if(g.rosterPin!==pin||signed.rosterDigest(g.pins,g.forbidden)!==pin)deny("runtime roster mismatch");
 signed.verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,pin,g.terminalPin,g.expectedGeneration,g.expectedCommit);
 if(proposals.checkpointRoster(signers,pins,g.pins,[...new Set([...forbidden,...g.forbidden])])!==signerPin)deny("checkpoint signer anchor mismatch");
 const records=verifyChain(chain,pin,reviewerPin,signerPin,signers,terminal),last=records[records.length-1];
 if(!proposals.checkpointPayload(last).equals(proposals.checkpointPayload(latestCheckpoint.record)))deny("latest checkpoint binding mismatch");
 const a=proposals.auditAttested(proposalFile,leaseFile,pin,reviewerPin,pins,forbidden,g.pins,signers,signerPin,latestCheckpoint,g.forbidden);
 if(fs.realpathSync.native(proposalFile)===fs.realpathSync.native(leaseFile))deny("distinct registry paths required");
 const l=open(leaseFile);let p;
 try{p=open(proposalFile);
 const lh=l.prepare("SELECT * FROM v295_head WHERE id=1").get(),ph=p.prepare("SELECT * FROM v296_head WHERE id=1").get(),rh=l.prepare("SELECT * FROM v293_head WHERE id=1").get();
 if(!lh||!ph||!rh||lh.digest!==last.leaseHead||lh.sequence!==last.leaseCount||ph.digest!==last.proposalHead||ph.sequence!==last.proposalCount||rh.digest!==g.terminalPin||rh.generation!==g.expectedGeneration||rh.roster!==pin)deny("registry snapshot changed");
 const generations=l.prepare("SELECT generation,digest,evidence FROM v293_generations ORDER BY generation LIMIT 1001").all();
 if(generations.length!==g.chain.length||generations.some((r,i)=>r.generation!==i+1||r.digest!==signed.recordDigest(g.chain[i])||r.digest!==signed.recordDigest(JSON.parse(r.evidence))))deny("runtime generation history mismatch");
 const rows=p.prepare("SELECT * FROM v296_proposals ORDER BY sequence LIMIT 1001").all();
 if(rows.length!==last.proposalCount)deny("proposal snapshot changed");
 let previous=proposals.genesis(pin,reviewerPin);const pp=[previous],targets=new Map();
 for(let i=0;i<rows.length;i++){
 const row=rows[i],q=JSON.parse(row.evidence),r=q.record;
 if(!q||Object.keys(q).sort().join(',')!=='record,signatures')deny('invalid historical recovery envelope');
 if(!Array.isArray(q.signatures)||q.signatures.length!==2)deny("historical recovery signature count mismatch");
 const keys=new Map(pins.map(k=>[k.id,createPublicKey(k.publicKeyPem)])),seen=new Set();
 for(const s of q.signatures){if(!s||Object.keys(s).sort().join(',')!=='reviewerId,signature'||!keys.has(s.reviewerId)||seen.has(s.reviewerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid historical recovery signature");const b=Buffer.from(s.signature,"base64");if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,lease.recoveryPayload(r),keys.get(s.reviewerId),b))deny("historical recovery signature mismatch");seen.add(s.reviewerId);}
 if(row.sequence!==i+1||row.previous!==previous||row.nonce!==r.nonce||r.roster!==pin||r.reviewerPin!==reviewerPin||r.leaseCount!==row.lease_count||targets.has(row.nonce))deny("proposal snapshot continuity mismatch");
 const id=hash([lease.DOMAIN,lease.recoveryPayload(r).toString("base64")]);
 if(id!==row.proposal_id)deny("proposal identity mismatch");
 const d=hash([proposals.DOMAIN,"ENTRY",i+1,previous,id,row.evidence,row.lease_count]);
 if(d!==row.digest)deny("proposal snapshot digest mismatch");
 targets.set(row.nonce,{r,count:row.lease_count,checked:false});previous=d;pp.push(d);
 }
 if(previous!==last.proposalHead)deny("proposal snapshot tip mismatch");
 const lp=[lease.genesis(pin)],states=new Map();let n=0,active=null,lastGeneration=0;
 const atCount=new Map();for(const t of targets.values()){if(!Number.isSafeInteger(t.count)||t.count<1||t.count>last.leaseCount||atCount.has(t.count))deny("invalid historical proposal position");atCount.set(t.count,t);}
 for(const e of l.prepare("SELECT * FROM v295_events ORDER BY sequence").iterate()){
 n++;if(n>last.leaseCount||e.sequence!==n||e.previous!==lp[n-1]||e.generation<lastGeneration||generations[e.generation-1]?.digest!==e.head)deny("historical lease continuity mismatch");
 const d=hash([lease.DOMAIN,"EVENT",n,e.previous,e.nonce,e.binding,e.generation,e.head,e.state,e.result_digest]);
 if(d!==e.digest)deny("historical lease digest mismatch");
 if(e.state==="VERIFIED"?typeof e.result_digest!=="string"||!/^[a-f0-9]{64}$/.test(e.result_digest):e.result_digest!==null)deny("historical result digest mismatch");
 const old=states.get(e.nonce);
 if(e.state==="PENDING"){if(old||active!==null)deny("overlapping historical leases");active=e.nonce;}
 else{if(active!==e.nonce||!old||old.state!=="PENDING"||!["VERIFIED","REJECTED"].includes(e.state)||old.binding!==e.binding||old.generation!==e.generation||old.head!==e.head)deny("historical lease transition mismatch");active=null;}
 states.set(e.nonce,e);lastGeneration=e.generation;lp.push(d);
 const t=atCount.get(n);if(t){const s=states.get(t.r.nonce);if(active!==t.r.nonce||!s||s.state!=="PENDING"||t.r.leaseHead!==d||s.binding!==t.r.binding||s.generation!==t.r.generation||s.head!==t.r.runtimeHead)deny("historical recovery conditions mismatch");t.checked=true;}
 }
 const materialized=l.prepare("SELECT * FROM v294_leases LIMIT 10001").all();
 if(materialized.length!==states.size||materialized.some(r=>{const s=states.get(r.nonce);return !s||["binding","generation","head","state","result_digest"].some(k=>r[k]!==s[k]);}))deny("historical lease materialized mismatch");
 if(active!==null&&states.get(active).generation!==rh.generation)deny("pending lease generation mismatch");
 if(n!==last.leaseCount||lp[n]!==last.leaseHead||[...targets.values()].some(t=>!t.checked))deny("historical recovery evidence incomplete");
 for(const c of records){if(lp[c.leaseCount]!==c.leaseHead||pp[c.proposalCount]!==c.proposalHead)deny("historical checkpoint prefix mismatch");for(let i=0;i<c.proposalCount;i++)if(rows[i].lease_count>c.leaseCount)deny("checkpoint precedes proposal lease evidence");}
 return Object.freeze({...a,checkpointsChecked:records.length,historicalLeaseSnapshotsReplayed:true,historicalWallClockTimeVerified:false,historicalRecoveryConditionsChecked:targets.size,atomicCrossRegistrySnapshot:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{try{if(p)p.close();}finally{l.close();}}
}
module.exports={DOMAIN,genesis,payload,checkpointDigest,verifyChain,auditHistory};
