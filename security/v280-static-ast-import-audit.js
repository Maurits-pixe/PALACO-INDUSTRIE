"use strict";
const {createHash}=require("node:crypto");
const {audit: auditSource}=require("./v276-constitutional-source-integrity-gate");
const {DOMAIN: EVIDENCE_DOMAIN}=require("./v277-static-import-evidence-binding");
const DOMAIN="PALACO-INDUSTRIE/v280/static-ast-import-audit/1";
function deny(s){throw Error("DENY: "+s);}
function hash(s){return createHash("sha256").update(s).digest("hex");}
const CONFIGURATION=Object.freeze({ecmaVersion:2024,sourceType:"script"});
const CONFIGURATION_DIGEST=hash(JSON.stringify(CONFIGURATION));
const CONTEXT_DOMAIN=DOMAIN+"/configuration-binding/1";
// Parser adapter must be supplied by the trusted host, not by an evidence bundle.
// This deliberately supports only direct CommonJS require calls and a narrow builtin allowlist.
function extract(ast){
 if(!ast||ast.type!=="Program")deny("invalid parser AST");
 const stack=[{node:ast,parent:null,key:null}],seen=new Set(),imports=new Set();let count=0;
 while(stack.length){
 const {node:n,parent:p,key}=stack.pop();
 if(!n||typeof n!=="object"||seen.has(n)||++count>100000)deny("invalid AST graph");
 seen.add(n);
 if(typeof n.type!=="string")deny("invalid AST node");
 if(["ImportExpression","ImportDeclaration","ExportAllDeclaration","ExportNamedDeclaration","ExportDefaultDeclaration","WithStatement"].includes(n.type))deny("unsupported import syntax");
 if(n.type==="Identifier"&&["eval","Function","process","global","globalThis","Reflect","arguments"].includes(n.name))deny("unsupported loader capability");
 if(n.type==="Identifier"&&n.name==="module"){
 if(!p||p.type!=="MemberExpression"||key!=="object"||p.computed||p.optional||p.property?.type!=="Identifier"||p.property.name!=="exports")deny("unsupported loader capability");
 }
 if(n.type==="Identifier"&&n.name==="require"){
 if(!p||p.type!=="CallExpression"||key!=="callee"||p.optional||!Array.isArray(p.arguments)||p.arguments.length!==1||p.arguments[0].type!=="Literal"||typeof p.arguments[0].value!=="string")deny("unsupported require reference");
 const spec=p.arguments[0].value;
 if(/^\.\/v[0-9]+-[a-z0-9-]+(?:\.js)?$/.test(spec)){imports.add(spec.slice(2).replace(/(?:\.js)?$/,".js"));}
 else if(!["node:crypto","node:sqlite","node:fs","node:path","node:perf_hooks","node:child_process","node:util"].includes(spec))deny("unsupported module specifier");
 }
 for(const [k,v] of Object.entries(n)){
 if(k==="loc"||k==="range"||k==="start"||k==="end")continue;
 if(Array.isArray(v)){for(const child of v){if(child&&typeof child==="object"&&typeof child.type==="string")stack.push({node:child,parent:n,key:k});}}
 else if(v&&typeof v==="object"&&typeof v.type==="string")stack.push({node:v,parent:n,key:k});
 }
 }
 return [...imports].sort();
}
function audit(root,manifest,sources,manifestPin,parse){
 const v=auditSource(root,manifest,sources,manifestPin);
 if(typeof parse!=="function")deny("trusted parser adapter unavailable");
 if(sources.length>64||v.sourceBytesChecked>2000000)deny("AST analysis budget exceeded");
 // Capture and revalidate a detached inventory before invoking any parser callback.
 const snapshotManifest=manifest.map(m=>({name:m.name,sha256:m.sha256,dependencies:[...m.dependencies],domain:m.domain}));
 const snapshotSources=sources.map(s=>({name:s.name,source:s.source}));
 const verifiedSnapshot=auditSource(root,snapshotManifest,snapshotSources,manifestPin);
 if(snapshotSources.length>64||verifiedSnapshot.sourceBytesChecked>2000000)deny("AST analysis budget exceeded");
 if(verifiedSnapshot.manifestDigest!==v.manifestDigest||verifiedSnapshot.modulesChecked!==v.modulesChecked||verifiedSnapshot.sourceBytesChecked!==v.sourceBytesChecked)deny("snapshot verification mismatch");
 const rows=[],map=new Map(snapshotManifest.map(m=>[m.name,m]));
 for(const s of snapshotSources){const ast=parse(s.source,{...CONFIGURATION}),imports=extract(ast);if(JSON.stringify(imports)!==JSON.stringify([...map.get(s.name).dependencies].sort()))deny("AST import mismatch");rows.push([s.name,imports]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:1);
 const astReportDigest=hash(JSON.stringify([DOMAIN,verifiedSnapshot.manifestDigest,rows]));
 const normalizedReports=rows.map(([name,imports])=>({name,sourceDigest:map.get(name).sha256,imports,dynamicImports:0,unsupportedSyntax:0}));
 const adapterEvidenceDigest=hash(JSON.stringify([EVIDENCE_DOMAIN,verifiedSnapshot.manifestDigest,normalizedReports]));
 const configurationBoundReportDigest=hash(JSON.stringify([CONTEXT_DOMAIN,verifiedSnapshot.manifestDigest,astReportDigest,CONFIGURATION_DIGEST]));
 return Object.freeze({...verifiedSnapshot,verdict:"HOST_ADAPTER_AST_CONSISTENCY_ONLY",astReportDigest,adapterEvidenceDigest,requestedParserConfigurationDigest:CONFIGURATION_DIGEST,configurationBoundReportDigest,parserConfigurationExecutionVerified:false,astReportsChecked:rows.length,adapterReportedImportsMatch:true,actualImportsIndependentlyParsed:false,parserProvenanceVerified:false,runtimeModuleIntegrityVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,extract,audit,requestedConfigurationDigest:()=>CONFIGURATION_DIGEST};
