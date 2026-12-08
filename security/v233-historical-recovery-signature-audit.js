"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash,createPublicKey,verify}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const registry=require("./v232-durable-recovery-proposal-registry");
const recovery=require("./v231-independent-signed-recovery-plan");
const DOMAIN="PALACO-INDUSTRIE/v233/historical-reviewer-trust/1";
const HEX=/^[a-f0-9]{64}$/,ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function identity(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function normalizeRoster(archiveId,epochs,forbidden){
 identity(archiveId);
 if(!Array.isArray(epochs)||epochs.length<1||epochs.length>10000||!Array.isArray(forbidden)||forbidden.length>10000)deny("invalid historical roster");
 const blocked=new Set(forbidden.map(digest)),owners=new Map(),retired=new Set();
 let previous=new Set(),last=0;
 const canonical=[],keysByEpoch=[];
 for(const epoch of epochs){
 exact(epoch,["startSequence","pins"]);
 if(!Number.isSafeInteger(epoch.startSequence)||epoch.startSequence<=last||epoch.startSequence>10000||(!last&&epoch.startSequence!==1)||!Array.isArray(epoch.pins)||epoch.pins.length!==2)deny("invalid roster sequence");
 const keys=new Map(),fps=new Set(),pins=[];
 for(const p of epoch.pins){
 exact(p,["id","publicKeyPem"]);identity(p.id);
 if(keys.has(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid reviewer pin");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid reviewer key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical reviewer key");
 const fp=hash(k.export({type:"spki",format:"der"}));
 if(blocked.has(fp)||fps.has(fp)||retired.has(fp)||(owners.has(fp)&&owners.get(fp)!==p.id))deny("forbidden, reused or retired key");
 owners.set(fp,p.id);fps.add(fp);keys.set(p.id,k);pins.push([p.id,p.publicKeyPem]);
 }
 for(const fp of previous)if(!fps.has(fp))retired.add(fp);
 previous=fps;last=epoch.startSequence;
 canonical.push([last,pins.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]);
 keysByEpoch.push({start:last,keys});
 }
 return {anchor:hash(JSON.stringify([DOMAIN,"ROSTER",archiveId,canonical,[...blocked].sort()])),keysByEpoch};
}
function rosterDigest(archiveId,epochs,forbidden){return normalizeRoster(archiveId,epochs,forbidden).anchor;}
// The roster anchor and registry head must be authenticated independently.
// Sequence ranges are externally asserted policy, not proof of signing time.
// Historical source snapshots are not replayed by this signature-only audit.
function auditHistoricalRecoverySignatures(filename,archiveId,head,count,epochs,forbidden,externalRosterDigest){
 digest(head);digest(externalRosterDigest);
 if(!Number.isSafeInteger(count)||count<0||count>10000)deny("invalid proposal count");
 const roster=normalizeRoster(archiveId,epochs,forbidden);
 if(roster.anchor!==externalRosterDigest)deny("external roster anchor mismatch");
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe archive path");
 const st=fs.lstatSync(filename);if(!st.isFile()||st.isSymbolicLink()||st.nlink!==1)deny("unsafe archive file");
 const db=new DatabaseSync(filename,{readOnly:true,timeout:3000});
 try{
 db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");
 const checks=db.prepare("PRAGMA integrity_check").all();if(checks.length!==1||checks[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const h=db.prepare("SELECT * FROM v232_head LIMIT 2").all();
 if(h.length!==1||h[0].id!==1||h[0].archive_id!==archiveId||h[0].sequence!==count||h[0].digest!==head)deny("proposal head mismatch");
 let n=0,prior=registry.genesis(archiveId),epoch=0;const seen=new Set(),nonces=new Map();let conflicts=0;
 for(const row of db.prepare("SELECT * FROM v232_proposals ORDER BY sequence").iterate()){
 n++;
 if(n>count||row.sequence!==n||row.previous_digest!==prior||seen.has(row.proposal_id)||typeof row.evidence!=="string"||row.evidence.length>8192)deny("proposal continuity mismatch");
 let e;try{e=JSON.parse(row.evidence);}catch{deny("invalid evidence");}
 if(!Array.isArray(e)||e.length!==2||typeof e[0]!=="string"||!Array.isArray(e[1])||e[1].length!==2||JSON.stringify(e)!==row.evidence)deny("invalid evidence");
 const payload=Buffer.from(e[0],"base64");
 if(payload.toString("base64")!==e[0]||hash(payload)!==row.proposal_id)deny("proposal identity mismatch");
 let p;try{p=JSON.parse(payload.toString("utf8"));}catch{deny("invalid payload");}
 if(!Array.isArray(p)||p.length!==8||p[1]!==archiveId)deny("historical archive mismatch");
 const record={domain:p[0],archiveId:p[1],challengeDigest:p[2],incidentHead:p[3],incidentCount:p[4],nonce:p[5],binding:p[6],action:p[7]};
 if(!recovery.recoveryPayload(record).equals(payload))deny("noncanonical historical payload");
 while(epoch+1<roster.keysByEpoch.length&&roster.keysByEpoch[epoch+1].start<=n)epoch++;
 const keys=roster.keysByEpoch[epoch].keys;let previousId="";
 for(const pair of e[1]){
 if(!Array.isArray(pair)||pair.length!==2||typeof pair[0]!=="string"||pair[0]<=previousId||typeof pair[1]!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(pair[1]))deny("invalid historical signer");
 const k=keys.get(pair[0]),sig=Buffer.from(pair[1],"base64");
 if(!k||sig.length!==64||sig.toString("base64")!==pair[1]||!verify(null,payload,k,sig))deny("historical signature mismatch");
 previousId=pair[0];
 }
 const ed=hash(row.evidence),next=hash(JSON.stringify([registry.DOMAIN,"ENTRY",n,prior,row.proposal_id,ed]));
 if(row.evidence_digest!==ed||row.digest!==next)deny("proposal digest mismatch");
 if(nonces.has(record.nonce)&&nonces.get(record.nonce)!==row.proposal_id)conflicts++;
 nonces.set(record.nonce,row.proposal_id);seen.add(row.proposal_id);prior=next;
 }
 if(n!==count||prior!==head)deny("proposal history incomplete");
 db.exec("COMMIT");
 return Object.freeze({verdict:conflicts?"HISTORICAL_PROPOSAL_CONFLICT_REVIEW_REQUIRED":"HISTORICAL_RECOVERY_SIGNATURES_VERIFIED_ONLY",proposalsChecked:n,signaturesChecked:n*2,conflictingProposals:conflicts,rosterDigest:roster.anchor,historicalSourceSnapshotsReplayed:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
 }finally{db.close();}
}
module.exports={DOMAIN,rosterDigest,auditHistoricalRecoverySignatures};
