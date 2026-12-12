"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const ledger=require("./v241-challenge-outcome-ledger");
const custody=require("./v238-independent-quarantine-custody");
const DOMAIN="PALACO-INDUSTRIE/v242/ledger-checkpoint/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function id(x){if(typeof x!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(x))deny("invalid identity");return x;}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function key(p){
 exact(p,["id","publicKeyPem"]);id(p.id);
 if(typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid checkpoint key");
 let k;try{k=createPublicKey(p.publicKeyPem);}catch{deny("invalid checkpoint key");}
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem)deny("noncanonical checkpoint key");
 return {k,fp:hash(k.export({type:"spki",format:"der"}))};
}
function policy(archiveId,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin){
 if(custody.custodianRosterDigest(archiveId,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin)!==custodianPin)deny("custodian anchor mismatch");
 if(!Array.isArray(signers)||signers.length!==2)deny("two checkpoint signers required");
 const blocked=new Set(forbidden),ids=new Set(),keys=new Map(),rows=[];
 for(const p of [...custodians,...attestors,...witnesses,...epochs.flatMap(e=>e.pins)]){blocked.add(key(p).fp);ids.add(p.id);}
 for(const p of signers){const {k,fp}=key(p);if(blocked.has(fp)||ids.has(p.id)||keys.has(p.id))deny("non-independent checkpoint signer");blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0);
 return {keys,anchor:hash(JSON.stringify([DOMAIN,"SIGNERS",id(archiveId),digest(custodianPin),rows]))};
}
function signerRosterDigest(...args){return policy(...args).anchor;}
function genesis(archiveId,custodianPin,signerPin){return hash(JSON.stringify([DOMAIN,"GENESIS",id(archiveId),digest(custodianPin),digest(signerPin)]));}
function checkpointPayload(r){
 exact(r,["archiveId","sequence","previous","eventCount","eventHead","custodianPin","signerPin"]);
 if(!Number.isSafeInteger(r.sequence)||r.sequence<1||r.sequence>1000||!Number.isSafeInteger(r.eventCount)||r.eventCount<0||r.eventCount>30000)deny("invalid checkpoint bounds");
 return Buffer.from(JSON.stringify([DOMAIN,"CHECKPOINT",id(r.archiveId),r.sequence,digest(r.previous),r.eventCount,digest(r.eventHead),digest(r.custodianPin),digest(r.signerPin)]));
}
function checkpointDigest(cp){return hash(JSON.stringify([DOMAIN,"SIGNED_CHECKPOINT",checkpointPayload(cp.record).toString("base64"),cp.signatures.map(s=>[s.signerId,s.signature]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0)]));}
function verifyChain(archiveId,chain,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,terminalPin){
 const p=policy(archiveId,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin);
 if(p.anchor!==signerPin)deny("signer anchor mismatch");
 digest(terminalPin);
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000)deny("invalid checkpoint chain");
 let previous=genesis(archiveId,custodianPin,signerPin),count=-1,head=null;const positions=[];
 for(let i=0;i<chain.length;i++){
 const cp=chain[i];exact(cp,["record","signatures"]);const r=cp.record,payload=checkpointPayload(r);
 if(r.archiveId!==archiveId||r.sequence!==i+1||r.previous!==previous||r.custodianPin!==custodianPin||r.signerPin!==signerPin||r.eventCount<count||(r.eventCount===count&&r.eventHead!==head)||(r.eventCount===0&&r.eventHead!==ledger.genesis(archiveId)))deny("checkpoint continuity mismatch");
 if(!Array.isArray(cp.signatures)||cp.signatures.length!==2)deny("two checkpoint signatures required");
 const seen=new Set();
 for(const s of cp.signatures){exact(s,["signerId","signature"]);
 if(!p.keys.has(s.signerId)||seen.has(s.signerId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid checkpoint signer");
 const b=Buffer.from(s.signature,"base64");
 if(b.length!==64||b.toString("base64")!==s.signature||!verify(null,payload,p.keys.get(s.signerId),b))deny("checkpoint signature mismatch");
 seen.add(s.signerId);}
 previous=checkpointDigest(cp);count=r.eventCount;head=r.eventHead;
 positions.push(Object.freeze({eventCount:count,eventHead:head,statementDigest:hash(payload)}));
 }
 if(previous!==terminalPin)deny("checkpoint tip mismatch");
 return Object.freeze({positions:Object.freeze(positions),authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
// Each historical bundle must carry independently authenticated artifact
// manifests and tips. No archive bytes or external retention are proven.
function auditAttestedLedger(filename,archiveId,head,count,chain,bundles,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,terminalPin){
 const args=[custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin];
 const checked=verifyChain(archiveId,chain,signers,...args,custodianPin,signerPin,terminalPin);
 const last=checked.positions[checked.positions.length-1];
 if(last.eventHead!==head||last.eventCount!==count)deny("terminal checkpoint binding mismatch");
 if(!Array.isArray(bundles)||bundles.length>1000)deny("invalid custody bundles");
 const byTip=new Map();let total=0;
 for(const b of bundles){
 exact(b,["chain","receipts","artifacts","checkpointTip","receiptTip"]);
 if(byTip.has(b.receiptTip)||!Array.isArray(b.chain))deny("duplicate or invalid custody bundle");
 total+=b.chain.length;if(total>10000)deny("custody replay budget exceeded");
 custody.verifyCustody(archiveId,b.chain,b.receipts,b.artifacts,...args,b.checkpointTip,custodianPin,b.receiptTip);
 byTip.set(b.receiptTip,{checkpointTip:b.checkpointTip,artifact:b.artifacts[b.artifacts.length-1]});
 }
 let audited=false;
 const a=ledger.auditLedger(filename,archiveId,head,count,...args,custodianPin,(issued,prefixes)=>{
 for(const p of checked.positions)if(prefixes[p.eventCount]!==p.eventHead)deny("historical ledger prefix mismatch");
 const used=new Set();
 for(const c of issued){
 const b=byTip.get(c.receiptTip);
 if(!b||b.checkpointTip!==c.checkpointTip||b.artifact.digest!==c.artifactDigest||b.artifact.bytes!==c.artifactBytes)deny("historical custody binding mismatch");
 used.add(c.receiptTip);
 }
 if(used.size!==byTip.size)deny("unused custody bundle");
 audited=true;
 });
 if(!audited)deny("historical audit incomplete");
 return Object.freeze({...a,checkpointsChecked:checked.positions.length,checkpointSignaturesChecked:checked.positions.length*2,historicalCustodyChainsReverified:true,historicalArtifactBytesReverified:false,actualExternalRetentionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function compareViews(archiveId,left,right,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,leftTip,rightTip){
 const args=[signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin];
 const a=verifyChain(archiveId,left,...args,leftTip),b=verifyChain(archiveId,right,...args,rightTip);
 let conflictSequence=null;
 for(let i=0;i<Math.min(a.positions.length,b.positions.length);i++)if(a.positions[i].statementDigest!==b.positions[i].statementDigest){conflictSequence=i+1;break;}
 const incidentId=conflictSequence===null?null:hash(JSON.stringify([DOMAIN,"SPLIT_VIEW",archiveId,signerPin,conflictSequence,[a.positions[conflictSequence-1].statementDigest,b.positions[conflictSequence-1].statementDigest].sort()]));
 return Object.freeze({verdict:conflictSequence===null?"LEDGER_CHECKPOINT_PREFIX_COMPATIBLE_ONLY":"LEDGER_CHECKPOINT_SPLIT_VIEW_REQUIRED",conflictSequence,incidentId,incidentPersisted:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,genesis,signerRosterDigest,checkpointPayload,checkpointDigest,verifyChain,auditAttestedLedger,compareViews};
