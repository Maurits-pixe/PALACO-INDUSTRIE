"use strict";
const {spawnSync}=require("node:child_process");
const {createHash,randomBytes}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const DOMAIN="PALACO-INDUSTRIE/v245/archive-audit-runtime/1";
const MAX_INPUT=16000000,MAX_OUTPUT=16384;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function binding(requestDigest,nonce,result){return hash(JSON.stringify([DOMAIN,"RESULT",requestDigest,nonce,result]));}
function validateResult(v,count,head){
 if(!v||Object.keys(v).sort().join(",")!=="authorization,digest,executionAllowed,historicalPrefixesChecked,historicalWitnessSignaturesReverified,incidentsChecked,releaseAllowed"||v.authorization!=="DENY"||v.executionAllowed!==false||v.releaseAllowed!==false||v.incidentsChecked!==count||v.digest!==head||v.historicalPrefixesChecked!==true||v.historicalWitnessSignaturesReverified!==true)deny("invalid child audit result");
 return Object.freeze({...v});
}
// Fixed worker, no shell, no inherited NODE_OPTIONS or application environment.
// Process separation and V8 heap cap are not an OS sandbox or total RSS cap.
function auditInProcess(args,timeoutMs=30000){
 if(!Array.isArray(args)||args.length!==11||!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)deny("invalid runtime request");
 const filename=args[0];
 if(typeof filename!=="string"||!path.isAbsolute(filename)||fs.realpathSync.native(filename)!==filename)deny("unsafe runtime archive path");
 const nonce=randomBytes(32).toString("hex");
 const input=JSON.stringify({domain:DOMAIN,nonce,args});
 if(Buffer.byteLength(input)>MAX_INPUT)deny("runtime input budget exceeded");
 const requestDigest=hash(input);
 const worker=path.join(__dirname,"v245-archive-audit-worker.js");
 const child=spawnSync(process.execPath,["--max-old-space-size=192",worker],{input,encoding:"utf8",timeout:timeoutMs,maxBuffer:MAX_OUTPUT,killSignal:"SIGKILL",shell:false,windowsHide:true,cwd:path.dirname(filename),env:{LANG:"C",TZ:"UTC"}});
 if(child.error||child.signal||child.status!==0)deny("isolated audit process failed");
 let reply;try{reply=JSON.parse(child.stdout);}catch{deny("invalid child protocol");}
 if(!reply||Object.keys(reply).sort().join(",")!=="binding,domain,nonce,requestDigest,result"||reply.domain!==DOMAIN||reply.nonce!==nonce||reply.requestDigest!==requestDigest||reply.binding!==binding(requestDigest,nonce,reply.result))deny("child response binding mismatch");
 return validateResult(reply.result,args[3],args[2]);
}
module.exports={DOMAIN,MAX_INPUT,MAX_OUTPUT,binding,auditInProcess};
