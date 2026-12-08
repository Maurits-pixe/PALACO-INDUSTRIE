"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {createHash}=require("node:crypto");
const {audit}=require("../security/v280-static-ast-import-audit");
const {DOMAIN}=require("../security/v276-constitutional-source-integrity-gate");
const hash=x=>createHash("sha256").update(x).digest("hex");
const root="v900-example.js";
const empty=()=>({type:"Program",body:[]});
function fixture(){
 const sources=[{name:root,source:"module.exports = {};"}];
 const manifest=[{name:root,sha256:hash(sources[0].source),dependencies:[],domain:"PALACO-INDUSTRIE/v900/example/1"}];
 const pin=hash(JSON.stringify([DOMAIN,root,manifest]));
 return {sources,manifest,pin};
}
function run(f,parse){return audit(root,f.manifest,f.sources,f.pin,parse);}
test("adapter consistency never promotes authorization or parser provenance",()=>{
 const v=run(fixture(),empty);
 assert.equal(v.verdict,"HOST_ADAPTER_AST_CONSISTENCY_ONLY");
 assert.equal(v.adapterReportedImportsMatch,true);
 for(const k of ["actualImportsIndependentlyParsed","parserProvenanceVerified","runtimeModuleIntegrityVerified","externalAnchorIndependentlyAuthenticated","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");
 assert.equal(v.astReportsChecked,1);
 assert.match(v.astReportDigest,/^[a-f0-9]{64}$/);
 assert.ok(Object.isFrozen(v));
});
test("manifest anchor mismatch rejects before parser invocation",()=>{
 const f=fixture();f.pin="0".repeat(64);let calls=0;
 assert.throws(()=>run(f,()=>{calls++;return empty();}),/DENY: manifest anchor mismatch/);
 assert.equal(calls,0);
});
test("source tampering rejects before parser invocation",()=>{
 const f=fixture();f.sources[0].source+=" ";let calls=0;
 assert.throws(()=>run(f,()=>{calls++;return empty();}),/DENY: source digest mismatch/);
 assert.equal(calls,0);
});
test("missing parser fails closed",()=>assert.throws(()=>run(fixture(),null),/DENY: trusted parser adapter unavailable/));
test("parser exception propagates without a success report",()=>assert.throws(()=>run(fixture(),()=>{throw Error("parse failure");}),/parse failure/));
test("invalid parser root fails closed",()=>assert.throws(()=>run(fixture(),()=>({type:"Identifier",name:"x"})),/DENY: invalid parser AST/));
test("undeclared adapter-reported local dependency rejects",()=>{
 const ast={type:"Program",body:[{type:"ExpressionStatement",expression:{type:"CallExpression",callee:{type:"Identifier",name:"require"},arguments:[{type:"Literal",value:"./v901-extra"}]}}]};
 assert.throws(()=>run(fixture(),()=>ast),/DENY: AST import mismatch/);
});
test("parser receives exact source and script configuration",()=>{
 const f=fixture();let calls=0;
 run(f,(source,options)=>{calls++;assert.equal(source,f.sources[0].source);assert.deepEqual(options,{ecmaVersion:2024,sourceType:"script"});return empty();});
 assert.equal(calls,1);
});
test("identical inputs produce deterministic report digest",()=>{
 const f=fixture();assert.equal(run(f,empty).astReportDigest,run(f,empty).astReportDigest);
});

function twoModules(){
 const f=fixture(),child="v901-child.js";
 f.sources[0].source='require("./v901-child");';
 f.sources.push({name:child,source:"module.exports = {};"});
 f.manifest[0].sha256=hash(f.sources[0].source);
 f.manifest[0].dependencies=[child];
 f.manifest.push({name:child,sha256:hash(f.sources[1].source),dependencies:[],domain:"PALACO-INDUSTRIE/v901/child/1"});
 f.pin=hash(JSON.stringify([DOMAIN,root,f.manifest]));
 return f;
}
const childImport=()=>({type:"Program",body:[{type:"ExpressionStatement",expression:{type:"CallExpression",callee:{type:"Identifier",name:"require"},arguments:[{type:"Literal",value:"./v901-child"}]}}]});
test("parser cannot rewrite the verified dependency declaration",()=>{
 const f=twoModules();
 assert.throws(()=>run(f,()=>{f.manifest[0].dependencies.length=0;return empty();}),/DENY: AST import mismatch/);
});
test("parser cannot substitute a later verified source",()=>{
 const f=twoModules();const original=f.sources[1].source;let calls=0;
 const v=run(f,src=>{if(++calls===1){f.sources[1].source="changed";return childImport();}assert.equal(src,original);return empty();});
 assert.equal(calls,2);assert.equal(v.authorization,"DENY");
});
test("parser cannot remove remaining verified inventory entries",()=>{
 const f=twoModules();let calls=0;
 const v=run(f,()=>{if(++calls===1){f.sources.pop();return childImport();}return empty();});
 assert.equal(calls,2);assert.equal(v.astReportsChecked,2);
});

test("snapshot report digest matches independently constructed canonical envelope",()=>{
 const f=twoModules();
 const v=run(f,src=>src===f.sources[0].source?childImport():empty());
 const expected=hash(JSON.stringify([require("../security/v280-static-ast-import-audit").DOMAIN,f.pin,[[root,["v901-child.js"]],["v901-child.js",[]]]]));
 assert.equal(v.astReportDigest,expected);
 assert.equal(v.manifestDigest,f.pin);
 assert.equal(v.modulesChecked,2);
 assert.equal(v.sourceBytesChecked,f.sources.reduce((n,s)=>n+Buffer.byteLength(s.source),0));
});
test("inventory permutation preserves canonical snapshot report",()=>{
 const f=twoModules();
 const parse=src=>src.startsWith("require")?childImport():empty();
 const first=run(f,parse);
 f.sources.reverse();f.manifest.reverse();
 const second=run(f,parse);
 assert.equal(first.astReportDigest,second.astReportDigest);
 assert.equal(first.manifestDigest,second.manifestDigest);
});
test("changed verified source bytes change the snapshot report digest",()=>{
 const f=fixture(),first=run(f,empty);
 f.sources[0].source+=" ";
 f.manifest[0].sha256=hash(f.sources[0].source);
 f.pin=hash(JSON.stringify([DOMAIN,root,f.manifest]));
 const second=run(f,empty);
 assert.notEqual(first.astReportDigest,second.astReportDigest);
 assert.notEqual(first.manifestDigest,second.manifestDigest);
});
test("callback mutation cannot alter the snapshot report envelope",()=>{
 const f=twoModules();
 const parse=src=>src.startsWith("require")?childImport():empty();
 const baseline=run(f,parse);
 const actual=run(f,src=>{
  f.manifest[0].sha256="0".repeat(64);
  f.sources[0].name="v999-other.js";
  f.sources[1].source="replaced";
  return parse(src);
 });
 assert.deepEqual(actual,baseline);
});
test("snapshot byte budget rejects before parser invocation",()=>{
 const f=fixture();f.sources[0].source=" ".repeat(2000001);
 f.manifest[0].sha256=hash(f.sources[0].source);
 f.pin=hash(JSON.stringify([DOMAIN,root,f.manifest]));
 let calls=0;
 assert.throws(()=>run(f,()=>{calls++;return empty();}),/DENY: AST analysis budget exceeded/);
 assert.equal(calls,0);
});

test("requested parser configuration is bound to the audit context without claiming execution proof",()=>{
 const v=run(fixture(),empty);
 const configDigest=hash(JSON.stringify({ecmaVersion:2024,sourceType:"script"}));
 const astDomain=require("../security/v280-static-ast-import-audit").DOMAIN;
 assert.equal(v.requestedParserConfigurationDigest,configDigest);
 assert.equal(v.configurationBoundReportDigest,hash(JSON.stringify([astDomain+"/configuration-binding/1",v.manifestDigest,v.astReportDigest,configDigest])));
 assert.equal(v.parserConfigurationExecutionVerified,false);
 assert.equal(v.authorization,"DENY");
});
test("parser configuration mutation cannot affect subsequent invocation or context digest",()=>{
 const f=twoModules();let calls=0;
 const parse=src=>src.startsWith("require")?childImport():empty();
 const baseline=run(f,parse);
 const actual=run(f,(src,options)=>{
  calls++;
  assert.deepEqual(options,{ecmaVersion:2024,sourceType:"script"});
  options.ecmaVersion=5;options.sourceType="module";
  return parse(src);
 });
 assert.equal(calls,2);
 assert.deepEqual(actual,baseline);
});
test("configuration context digest changes with verified source identity",()=>{
 const f=fixture(),first=run(f,empty);
 f.sources[0].source+=" ";
 f.manifest[0].sha256=hash(f.sources[0].source);
 f.pin=hash(JSON.stringify([DOMAIN,root,f.manifest]));
 const second=run(f,empty);
 assert.equal(first.requestedParserConfigurationDigest,second.requestedParserConfigurationDigest);
 assert.notEqual(first.configurationBoundReportDigest,second.configurationBoundReportDigest);
});

test("adapter evidence digest agrees with v277 canonical verifier",()=>{
 const f=twoModules();
 const v=run(f,src=>src.startsWith("require")?childImport():empty());
 const reports=f.manifest.map(m=>({name:m.name,sourceDigest:m.sha256,imports:[...m.dependencies],dynamicImports:0,unsupportedSyntax:0}));
 const e=require("../security/v277-static-import-evidence-binding").audit(root,f.manifest,f.sources,f.pin,reports,v.adapterEvidenceDigest);
 assert.equal(e.reportDigest,v.adapterEvidenceDigest);
 assert.equal(e.actualImportsIndependentlyParsed,false);
 assert.equal(v.authorization,"DENY");
});
test("adapter evidence digest remains canonical across inventory order",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty();
 const first=run(f,parse);
 f.sources.reverse();f.manifest.reverse();
 assert.equal(run(f,parse).adapterEvidenceDigest,first.adapterEvidenceDigest);
});
test("adapter evidence digest rejects a different verified source identity",()=>{
 const f=fixture(),first=run(f,empty);
 f.sources[0].source+=" ";
 f.manifest[0].sha256=hash(f.sources[0].source);
 f.pin=hash(JSON.stringify([DOMAIN,root,f.manifest]));
 const reports=f.manifest.map(m=>({name:m.name,sourceDigest:m.sha256,imports:[],dynamicImports:0,unsupportedSyntax:0}));
 assert.throws(()=>require("../security/v277-static-import-evidence-binding").audit(root,f.manifest,f.sources,f.pin,reports,first.adapterEvidenceDigest),/DENY: parser report anchor mismatch/);
 assert.notEqual(run(f,empty).adapterEvidenceDigest,first.adapterEvidenceDigest);
});
