"use strict";
const {spawnSync}=require("node:child_process");
const {createHash,randomBytes}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const provenance=require("./v246-verified-runtime-provenance");
const runtime=require("./v245-isolated-archive-audit-runtime");
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
// The external pin authenticates the JS dependency set, not Node or SQLite.
function auditVerifiedRuntime(args,manifest,pin,timeoutMs=30000){
 if(!Array.isArray(args)||args.length!==13||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)deny("invalid runtime request");
 const filename=args[0];
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe runtime archive path");
 const nonce=randomBytes(32).toString("hex"),input=JSON.stringify({domain:runtime.DOMAIN,nonce,args});
 if(Buffer.byteLength(input)>runtime.MAX_INPUT)deny("runtime input budget exceeded");
 const requestDigest=hash(input);
 return provenance.withVerifiedRuntime(__dirname,manifest,pin,worker=>{
 const child=spawnSync(process.execPath,["--max-old-space-size=192",worker],{input,encoding:"utf8",timeout:timeoutMs,maxBuffer:runtime.MAX_OUTPUT,killSignal:"SIGKILL",shell:false,windowsHide:true,cwd:path.dirname(filename),env:{LANG:"C",TZ:"UTC"}});
 if(child.error||child.signal||child.status!==0)deny("verified audit process failed");
 let reply;try{reply=JSON.parse(child.stdout);}catch{deny("invalid child protocol");}
 if(!reply||Object.keys(reply).sort().join(",")!=="binding,domain,nonce,requestDigest,result"||reply.domain!==runtime.DOMAIN||reply.nonce!==nonce||reply.requestDigest!==requestDigest||reply.binding!==runtime.binding(requestDigest,nonce,reply.result))deny("child response binding mismatch");
 const v=reply.result;
 if(!v||Object.keys(v).sort().join(",")!=="authorization,digest,executionAllowed,historicalPrefixesChecked,historicalWitnessSignaturesReverified,incidentsChecked,releaseAllowed"||v.authorization!=="DENY"||v.executionAllowed!==false||v.releaseAllowed!==false||v.incidentsChecked!==args[3]||v.digest!==args[2]||v.historicalPrefixesChecked!==true||v.historicalWitnessSignaturesReverified!==true)deny("invalid child audit result");
 return Object.freeze({...v,runtimeManifestDigest:pin,runtimeFilesChecked:provenance.FILES.length,externalRuntimeAnchorAuthenticated:false});
 });
}
module.exports={auditVerifiedRuntime};
