"use strict";
const {createHash}=require("node:crypto");
const {withIsolatedArchive}=require("./v244-isolated-archive-snapshot");
const {auditInProcess}=require("./v245-isolated-archive-audit-runtime");
const {auditSignedRuntime}=require("./v247-signed-runtime-manifest");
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
// Private snapshot isolation protects against source-path replacement during SQLite replay.
function auditArchives(runtimeAudit,filename,archiveId,head,count,chain,bundles,archives,signers,custodians,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,custodianPin,signerPin,terminalPin){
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
 const result=withIsolatedArchive(item.filename,e.manifest,copy=>runtimeAudit([copy,archiveId,e.record.incidentHead,e.record.incidentCount,e.chain,attestors,witnesses,epochs,forbidden,initialPin,witnessPin,attestorPin,item.checkpointTip]));
 incidents+=result.incidentsChecked;seen.add(item.checkpointTip);paths.add(item.filename);
 }
 if(seen.size!==expected.size)deny("incomplete historical archive coverage");
 return Object.freeze({...a,archivesChecked:seen.size,archiveBytesChecked:total,historicalIncidentsChecked:incidents,historicalArtifactBytesReverified:true,historicalQuarantineArchivesReverified:true,isolatedArchiveSnapshots:true,separateArchiveAuditProcess:true,actualExternalRetentionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
// Legacy draft compatibility only; no signed-runtime claim is made.
function auditHistoricalArchives(...args){return auditArchives(auditInProcess,...args);}
// The signed route has no fallback to the legacy worker.
function auditSignedHistoricalArchives(gate,...args){
 if(!gate)deny("signed runtime gate required");
 const snapshot=structuredClone(gate);
 // Verify even when the ledger has no historical archive files.
 const checked=require("./v247-signed-runtime-manifest").verifyManifest(snapshot.chain,snapshot.manifest,snapshot.pins,snapshot.forbidden,snapshot.rosterPin,snapshot.terminalPin,snapshot.expectedGeneration,snapshot.expectedCommit);
 const a=auditArchives(workerArgs=>auditSignedRuntime(workerArgs,snapshot),...args);
 return Object.freeze({...a,runtimeSignaturesVerified:true,runtimeGeneration:checked.generation,runtimeCommit:checked.commit,runtimeManifestDigest:checked.manifestDigest,gitHubCommitIndependentlyVerified:false});
}
module.exports={DOMAIN,MAX_FILE,MAX_TOTAL,MAX_FILES,auditHistoricalArchives,auditSignedHistoricalArchives};
