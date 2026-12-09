"use strict";
const {createHash}=require("node:crypto");
const {auditSnapshot: auditSourceSnapshot}=require("./v276-constitutional-source-integrity-gate");
const DOMAIN="PALACO-INDUSTRIE/v277/parser-evidence-binding/1";
function deny(s){throw Error("DENY: "+s);}
function hash(s){return createHash("sha256").update(s).digest("hex");}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!d.enumerable||!("value" in d);}))deny("invalid parser evidence record");}
// Parser reports are supplied evidence, not proof that a trusted parser ran.
// No source evaluation, parser loading or dependency installation occurs here.
function audit(root,manifest,sources,manifestPin,reports,reportPin){
 const verified=auditSourceSnapshot(root,manifest,sources,manifestPin),v=verified.report;
 if(!Array.isArray(reports)||reports.length!==v.modulesChecked)deny("incomplete parser report coverage");
 const modules=new Map(verified.manifest.map(m=>[m.name,m])),seen=new Set(),normalized=[];
 for(const r of reports){
 exact(r,["name","sourceDigest","imports","dynamicImports","unsupportedSyntax"]);
 const m=modules.get(r.name);
 if(!m||seen.has(r.name)||r.sourceDigest!==m.sha256)deny("parser report source binding mismatch");
 if(r.dynamicImports!==0||r.unsupportedSyntax!==0)deny("unresolved import syntax");
 if(!Array.isArray(r.imports)||r.imports.length>64||r.imports.some(x=>typeof x!=="string"))deny("invalid import report");
 const imports=[...r.imports].sort();
 if(new Set(imports).size!==imports.length||JSON.stringify(imports)!==JSON.stringify([...m.dependencies].sort()))deny("declared import mismatch");
 seen.add(r.name);normalized.push({name:r.name,sourceDigest:r.sourceDigest,imports,dynamicImports:0,unsupportedSyntax:0});
 }
 normalized.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 const reportDigest=hash(JSON.stringify([DOMAIN,v.manifestDigest,normalized]));
 if(reportDigest!==reportPin)deny("parser report anchor mismatch");
 return Object.freeze({...v,verdict:"ANCHORED_PARSER_REPORT_CONSISTENCY_ONLY",reportDigest,parserReportsChecked:seen.size,reportedImportsMatchManifest:true,actualImportsIndependentlyParsed:false,parserProvenanceVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,audit};
