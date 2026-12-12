"use strict";
const {spawnSync}=require("node:child_process"),{createHash,randomBytes}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const provenance=require("./v306-constitutional-recovery-runtime-provenance");
const DOMAIN="PALACO-INDUSTRIE/v306/constitutional-recovery-archive-runtime/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function auditVerified(args,manifest,pin,timeoutMs=30000){
 if(!Array.isArray(args)||args.length!==11||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)deny("invalid runtime request");
 const file=args[0];if(typeof file!=="string"||!path.isAbsolute(file)||fs.realpathSync.native(file)!==file)deny("unsafe ledger path");
 const nonce=randomBytes(32).toString("hex"),input=JSON.stringify({domain:DOMAIN,nonce,args});
 if(Buffer.byteLength(input)>16777216)deny("runtime input budget exceeded");
 const requestDigest=hash(input);
 return provenance.withVerifiedRuntime(__dirname,manifest,pin,worker=>{
 const child=spawnSync(process.execPath,["--max-old-space-size=192",worker],{input,encoding:"utf8",timeout:timeoutMs,maxBuffer:16384,killSignal:"SIGKILL",shell:false,windowsHide:true,cwd:path.dirname(file),env:{LANG:"C",TZ:"UTC"}});
 if(child.error||child.signal||child.status!==0)deny("verified audit process failed");
 let reply;try{reply=JSON.parse(child.stdout);}catch{deny("invalid child protocol");}
 if(!reply||Object.keys(reply).sort().join(",")!=="binding,domain,nonce,requestDigest,result"||reply.domain!==DOMAIN||reply.nonce!==nonce||reply.requestDigest!==requestDigest||reply.binding!==hash(JSON.stringify([DOMAIN,requestDigest,nonce,reply.result])))deny("child response binding mismatch");
 const v=reply.result;
 if(!v||v.authorization!=="DENY"||v.executionAllowed!==false||v.releaseAllowed!==false||v.eventsChecked!==args[4]||v.archivesChecked!==args[10].length||v.historicalArtifactBytesReverified!==true||v.historicalQuarantineEvidenceReverified!==true||v.historicalPrefixesReverified!==true||v.historicalResponsesReverified!==true||v.atomicCrossArchiveSnapshot!==false||v.externalRetentionVerified!==false||v.externalAnchorIndependentlyAuthenticated!==false)deny("invalid child audit result");
 return Object.freeze({...v,runtimeManifestDigest:pin,runtimeFilesChecked:provenance.FILES.length,externalRuntimeAnchorAuthenticated:false,osSandboxVerified:false,nodeExecutableProvenanceVerified:false});
 });
}
module.exports={DOMAIN,auditVerified};
