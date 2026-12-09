"use strict";
const attest=require("./v304-independent-constitutional-recovery-challenge-attestation");
const quarantine=require("./v299-independent-constitutional-recovery-quarantine-attestation");
const isolated=require("./v244-isolated-archive-snapshot");
const DOMAIN="PALACO-INDUSTRIE/v305/historical-constitutional-recovery-archive-replay/1";
function deny(s){throw Error("DENY: "+s);}
function auditArchives(file,p,policy,head,count,bundles,pins,pin,chain,terminal,archives){
 const bs=structuredClone(bundles),as=structuredClone(archives);
 const q=structuredClone(p),ps=structuredClone(pins),cs=structuredClone(chain);
 if(!Array.isArray(as)||as.length>1000)deny("invalid archive coverage");
 const a=attest.auditAttested(file,q,policy,head,count,bs,ps,pin,cs,terminal);
 const expected=new Map();
 for(const b of bs){
 for(let i=0;i<b.chain.length;i++){
 const c=b.chain[i],tip=quarantine.checkpointDigest(c),m=b.artifacts[i],old=expected.get(tip);
 if(old&&(old.m.digest!==m.digest||old.m.bytes!==m.bytes))deny("conflicting historical archive manifest");
 if(!old)expected.set(tip,{b,m,index:i});
 }
 }
 if(expected.size!==as.length)deny("incomplete historical archive coverage");
 const seen=new Set(),paths=new Set();let total=0;
 for(const entry of as){
 if(!entry||Object.keys(entry).sort().join(",")!=="checkpointTip,filename")deny("invalid archive descriptor");
 const e=expected.get(entry.checkpointTip);
 if(!e||seen.has(entry.checkpointTip)||paths.has(entry.filename)||entry.filename===file)deny("unexpected or duplicate archive");
 total+=e.m.bytes;if(total>512000000)deny("archive byte budget exceeded");
 seen.add(entry.checkpointTip);paths.add(entry.filename);
 }
 for(const entry of as){
 const {b,m,index}=expected.get(entry.checkpointTip),c=b.chain[index].record;
 isolated.withIsolatedArchive(entry.filename,m,snapshot=>{
 const v=quarantine.auditAttested(snapshot,b.p,c.policy,c.incidentHead,c.incidentCount,b.attestors,b.attestorPin,b.chain.slice(0,index+1),entry.checkpointTip);
 if(!v.historicalPrefixesReverified||v.incidentsChecked!==c.incidentCount)deny("historical archive audit incomplete");
 });
 }
 return Object.freeze({...a,archivesChecked:seen.size,archiveBytesReverified:total,historicalArtifactBytesReverified:true,historicalQuarantineEvidenceReverified:true,atomicCrossArchiveSnapshot:false,externalRetentionVerified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,auditArchives};
