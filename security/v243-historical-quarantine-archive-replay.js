"use strict";
const {createHash}=require("node:crypto");
const {DatabaseSync}=require("node:sqlite");
const fs=require("node:fs"),path=require("node:path");
const ledger=require("./v242-independent-challenge-ledger-checkpoint");
const attest=require("./v237-independent-quarantine-checkpoint-attestation");
const DOMAIN="PALACO-INDUSTRIE/v243/historical-archive-replay/1";
const MAX_FILE=128000000,MAX_TOTAL=512000000,MAX_FILES=1000;
function deny(s){throw new Error("DENY: "+s);}
function exact(x,fields){
 if(!x||typeof x!=="object"||![Object.prototype,null].includes(Object.getPrototypeOf(x)))deny("invalid record");
 const keys=Reflect.ownKeys(x);
 if(keys.length!==fields.length||fields.some(k=>!keys.includes(k)))deny("unexpected fields");
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!("value" in d)||!d.enumerable)deny("non-data field");}
}
function verifyFile(filename,manifest){
 if(typeof filename!=="string"||!path.isAbsolute(filename)||path.normalize(filename)!==filename||fs.realpathSync.native(filename)!==filename)deny("unsafe archive path");
 if(!Number.isSafeInteger(manifest.bytes)||manifest.bytes<1||manifest.bytes>MAX_FILE||typeof manifest.digest!=="string"||!/^[a-f0-9]{64}$/.test(manifest.digest))deny("invalid archive manifest");
 // Historical artifacts must be standalone, frozen SQLite snapshots.
 for(const suffix of ["-wal","-shm","-journal"])if(fs.existsSync(filename+suffix))deny("archive sidecar present");
 const fd=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
 const before=fs.fstatSync(fd,{bigint:true});
 if(!before.isFile()||before.nlink!==1n||before.size!==BigInt(manifest.bytes))deny("archive size or identity mismatch");
 const hash=createHash("sha256"),buffer=Buffer.alloc(65536);let total=0;
 while(total<manifest.bytes){const n=fs.readSync(fd,buffer,0,Math.min(buffer.length,manifest.bytes-total),total);if(n===0)deny("archive truncated");hash.update(buffer.subarray(0,n));total+=n;}
 if(fs.readSync(fd,buffer,0,1,total)!==0)deny("archive grew");
 const after=fs.fstatSync(fd,{bigint:true});
 if(before.size!==after.size||before.mtimeNs!==after.mtimeNs||before.ctimeNs!==after.ctimeNs)deny("archive changed during hash");
 if(hash.digest("hex")!==manifest.digest)deny("archive digest mismatch");
 return before;
 }finally{fs.closeSync(fd);}
}
// The containing directory must be independently frozen and protected from
// concurrent writers. Hashes before and after SQLite replay are not a lock.
function auditHistoricalArchives(filename,archiveId,head,count,chain,bundles,archives,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,terminalPin){
 const a=ledger.auditAttestedLedger(filename,archiveId,head,count,chain,bundles,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,terminalPin);
 if(!Array.isArray(archives)||archives.length>MAX_FILES)deny("archive count limit");
 const expected=new Map();
 for(const b of bundles)for(let i=0;i<b.chain.length;i++){
 const cp=b.chain[i],tip=attest.checkpointDigest(cp),m=b.artifacts[i],old=expected.get(tip);
 if(old&&(old.manifest.digest!==m.digest||old.manifest.bytes!==m.bytes))deny("conflicting historical archive manifest");
 if(!old)expected.set(tip,{manifest:m,record:cp.record,chain:b.chain.slice(0,i+1)});
 if(expected.size>MAX_FILES)deny("archive count limit");
 }
 if(archives.length!==expected.size)deny("incomplete historical archive coverage");
 let total=0,incidents=0;const seen=new Set(),paths=new Set();
 for(const item of archives){
 exact(item,["checkpointTip","filename"]);
 const e=expected.get(item.checkpointTip);
 if(!e||seen.has(item.checkpointTip)||paths.has(item.filename)||item.filename===filename)deny("duplicate or unknown historical archive");
 total+=e.manifest.bytes;if(total>MAX_TOTAL)deny("cumulative archive byte budget exceeded");
 const before=verifyFile(item.filename,e.manifest);
 const result=attest.auditAttestedQuarantine(item.filename,archiveId,e.record.incidentHead,e.record.incidentCount,e.chain,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,item.checkpointTip);
 const after=verifyFile(item.filename,e.manifest);
 if(before.dev!==after.dev||before.ino!==after.ino||before.ctimeNs!==after.ctimeNs||before.mtimeNs!==after.mtimeNs)deny("archive identity changed during replay");
 incidents+=result.incidentsChecked;seen.add(item.checkpointTip);paths.add(item.filename);
 }
 if(seen.size!==expected.size)deny("incomplete historical archive coverage");
 return Object.freeze({...a,archivesChecked:seen.size,archiveBytesChecked:total,historicalIncidentsChecked:incidents,historicalArtifactBytesReverified:true,historicalQuarantineArchivesReverified:true,actualExternalRetentionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,MAX_FILE,MAX_TOTAL,MAX_FILES,auditHistoricalArchives};
