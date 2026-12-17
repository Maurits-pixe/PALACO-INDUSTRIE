"use strict";
const {spawnSync}=require("node:child_process");
const {createHash}=require("node:crypto");
const source=require("./v276-constitutional-source-integrity-gate");
const DOMAIN="PALACO-INDUSTRIE/v279/isolated-syntax-reproduction/1";
function deny(s){throw Error("DENY: "+s);}
function hash(s){return createHash("sha256").update(s).digest("hex");}
// Node's syntax checker parses CommonJS source without executing it.
// This does not extract imports or constitute a sandbox for arbitrary parser code.
function audit(root,manifest,sources,manifestPin){
 const v=source.audit(root,manifest,sources,manifestPin);
 if(sources.length>64||v.sourceBytesChecked>2000000)deny("syntax reproduction budget exceeded");
 const rows=[],start=process.hrtime.bigint();
 for(const s of [...sources].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0)){
 const elapsed=Number((process.hrtime.bigint()-start)/1000000n),remaining=15000-elapsed;
 if(remaining<=0)deny("syntax reproduction deadline exceeded");
 const result=spawnSync(process.execPath,["--check","--input-type=commonjs"],{input:s.source,encoding:"utf8",timeout:Math.min(remaining,3000),maxBuffer:65536,env:{},windowsHide:true});
 if(result.error||result.signal||result.status!==0)deny("syntax check failed: "+s.name);
 rows.push([s.name,hash(s.source)]);
 }
 return Object.freeze({...v,verdict:"LOCAL_NODE_SYNTAX_REPRODUCTION_ONLY",syntaxChecksPassed:rows.length,syntaxReportDigest:hash(JSON.stringify([DOMAIN,v.manifestDigest,process.version,rows])),nodeVersion:process.version,sourceExecuted:false,actualImportsIndependentlyParsed:false,parserProvenanceVerified:false,isolatedSandboxVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,audit};
