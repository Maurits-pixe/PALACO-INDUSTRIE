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

function signedParserFixture(){
 const crypto=require("node:crypto");
 const provenance=require("../security/v278-independent-parser-provenance");
 const f=twoModules();
 const ast=run(f,src=>src.startsWith("require")?childImport():empty());
 const reports=f.manifest.map(m=>({name:m.name,sourceDigest:m.sha256,imports:[...m.dependencies],dynamicImports:0,unsupportedSyntax:0}));
 const parserBytes=Buffer.from("synthetic parser fixture; never executed");
 const configurationBytes=Buffer.from(JSON.stringify({ecmaVersion:2024,sourceType:"script"}));
 const keys=[crypto.generateKeyPairSync("ed25519"),crypto.generateKeyPairSync("ed25519")];
 const pins=keys.map((k,i)=>({id:"test-witness-"+i,publicKeyPem:k.publicKey.export({type:"spki",format:"pem"})}));
 const witnessPin=provenance.roster(pins);
 const record={parser:"synthetic-fixture",version:"1",parserDigest:hash(parserBytes),configurationDigest:hash(configurationBytes),manifestDigest:f.pin,reportDigest:ast.adapterEvidenceDigest,witnessPin};
 function signRecord(){return {record:{...record},signatures:keys.map((k,i)=>({witnessId:pins[i].id,signature:crypto.sign(null,provenance.payload(record),k.privateKey).toString("base64")}))};}
 const claim=signRecord();
 function verifyClaim(c=claim,witnesses=pins){return provenance.audit(root,f.manifest,f.sources,f.pin,reports,ast.adapterEvidenceDigest,parserBytes,configurationBytes,hash(parserBytes),ast.requestedParserConfigurationDigest,witnesses,witnessPin,c);}
 function verifyUnified(parse=src=>src.startsWith("require")?childImport():empty(),c=claim,config=configurationBytes,configPin=ast.requestedParserConfigurationDigest){
  return require("../security/v280-unified-parser-evidence-gate").audit(root,f.manifest,f.sources,f.pin,parse,reports,ast.adapterEvidenceDigest,parserBytes,config,hash(parserBytes),configPin,pins,witnessPin,c);
 }
 return {f,ast,record,claim,signRecord,verifyClaim,verifyUnified,pins};
}
test("two Ed25519 claims bind canonical AST evidence and requested configuration without execution proof",()=>{
 const f=signedParserFixture(),v=f.verifyClaim();
 assert.equal(v.reportDigest,f.ast.adapterEvidenceDigest);
 assert.equal(v.configurationDigest,f.ast.requestedParserConfigurationDigest);
 assert.equal(v.manifestDigest,f.ast.manifestDigest);
 assert.equal(v.parserWitnessSignaturesChecked,2);
 assert.equal(v.parserArtifactBytesVerified,true);
 for(const k of ["parserProvenanceVerified","actualImportsIndependentlyParsed","externalAnchorIndependentlyAuthenticated","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.equal(v.authorization,"DENY");
});
test("even two valid signatures cannot substitute a different AST evidence digest",()=>{
 const f=signedParserFixture();f.record.reportDigest="0".repeat(64);
 assert.throws(()=>f.verifyClaim(f.signRecord()),/DENY: parser claim binding mismatch/);
});
test("even two valid signatures cannot substitute requested parser configuration",()=>{
 const f=signedParserFixture();f.record.configurationDigest="0".repeat(64);
 assert.throws(()=>f.verifyClaim(f.signRecord()),/DENY: parser claim binding mismatch/);
});
test("duplicated witness receipt cannot satisfy two-witness AST evidence binding",()=>{
 const f=signedParserFixture();f.claim.signatures[1]={...f.claim.signatures[0]};
 assert.throws(()=>f.verifyClaim(),/DENY: invalid parser witness signature/);
});
test("altered signature cannot satisfy AST evidence binding",()=>{
 const f=signedParserFixture();
 const sig=Buffer.from(f.claim.signatures[0].signature,"base64");sig[0]^=1;
 f.claim.signatures[0].signature=sig.toString("base64");
 assert.throws(()=>f.verifyClaim(),/DENY: parser witness signature mismatch/);
});

test("unified gate binds both evidence paths to canonical convergence digest",()=>{
 const f=signedParserFixture(),v=f.verifyUnified(),signed=f.verifyClaim();
 const domain=require("../security/v280-unified-parser-evidence-gate").DOMAIN;
 assert.equal(v.convergenceDigest,hash(JSON.stringify([domain,f.ast.manifestDigest,f.ast.configurationBoundReportDigest,f.ast.adapterEvidenceDigest,signed.parserClaimDigest])));
 assert.equal(v.signedClaimsMatchAdapterReport,true);
 assert.equal(v.parserWitnessSignaturesChecked,2);
 assert.equal(v.parserReportsChecked,2);
 assert.equal(v.authorization,"DENY");
 for(const k of ["parserProvenanceVerified","actualImportsIndependentlyParsed","parserConfigurationExecutionVerified","externalAnchorIndependentlyAuthenticated","runtimeModuleIntegrityVerified","executionAllowed","releaseAllowed"])assert.equal(v[k],false,k);
 assert.ok(Object.isFrozen(v));
});
test("unified gate rejects invalid signature before host adapter invocation",()=>{
 const f=signedParserFixture();let calls=0;
 const sig=Buffer.from(f.claim.signatures[0].signature,"base64");sig[0]^=1;
 f.claim.signatures[0].signature=sig.toString("base64");
 assert.throws(()=>f.verifyUnified(()=>{calls++;return empty();}),/DENY: parser witness signature mismatch/);
 assert.equal(calls,0);
});
test("unified gate rejects incomplete host adapter import evidence",()=>{
 const f=signedParserFixture();
 assert.throws(()=>f.verifyUnified(empty),/DENY: AST import mismatch/);
});
test("unified gate rejects valid signatures over incompatible parser configuration",()=>{
 const f=signedParserFixture(),config=Buffer.from(JSON.stringify({ecmaVersion:5,sourceType:"script"}));
 f.record.configurationDigest=hash(config);
 let calls=0;
 assert.throws(()=>f.verifyUnified(src=>{calls++;return src.startsWith("require")?childImport():empty();},f.signRecord(),config,hash(config)),/DENY: parser evidence convergence mismatch: incompatible configuration/);
 assert.equal(calls,0);
});
test("unified gate produces deterministic convergence digest for repeated audit",()=>{
 const f=signedParserFixture();
 assert.deepEqual(f.verifyUnified(),f.verifyUnified());
});

test("unified gate invokes host adapter exactly once per module for compatible signed configuration",()=>{
 const f=signedParserFixture();let calls=0;
 const v=f.verifyUnified((src,options)=>{
  calls++;
  assert.equal(hash(JSON.stringify(options)),require("../security/v280-static-ast-import-audit").requestedConfigurationDigest());
  return src.startsWith("require")?childImport():empty();
 });
 assert.equal(calls,2);
 assert.equal(v.authorization,"DENY");
});

test("unified gate retains captured AST verifier after export replacement",()=>{
 const f=signedParserFixture(),baseline=f.verifyUnified();
 const mod=require("../security/v280-static-ast-import-audit");
 const original=mod.audit;let replacements=0;
 try{
  mod.audit=()=>{replacements++;throw Error("replacement AST verifier");};
  assert.deepEqual(f.verifyUnified(),baseline);
  assert.throws(()=>f.verifyUnified(empty),/DENY: AST import mismatch/);
  assert.equal(replacements,0);
 }finally{mod.audit=original;}
});
test("unified gate retains captured provenance verifier after export replacement",()=>{
 const f=signedParserFixture(),baseline=f.verifyUnified();
 const mod=require("../security/v278-independent-parser-provenance");
 const original=mod.audit;let replacements=0,calls=0;
 try{
  mod.audit=()=>{replacements++;throw Error("replacement provenance verifier");};
  assert.deepEqual(f.verifyUnified(),baseline);
  const sig=Buffer.from(f.claim.signatures[0].signature,"base64");sig[0]^=1;
  f.claim.signatures[0].signature=sig.toString("base64");
  assert.throws(()=>f.verifyUnified(()=>{calls++;return empty();}),/DENY: parser witness signature mismatch/);
  assert.equal(replacements,0);assert.equal(calls,0);
 }finally{mod.audit=original;}
});
test("unified gate retains captured configuration verifier after export replacement",()=>{
 const f=signedParserFixture(),baseline=f.verifyUnified();
 const mod=require("../security/v280-static-ast-import-audit");
 const original=mod.requestedConfigurationDigest;
 const config=Buffer.from(JSON.stringify({ecmaVersion:5,sourceType:"script"}));
 let replacements=0,calls=0;
 try{
  mod.requestedConfigurationDigest=()=>{replacements++;return hash(config);};
  assert.deepEqual(f.verifyUnified(),baseline);
  f.record.configurationDigest=hash(config);
  assert.throws(()=>f.verifyUnified(()=>{calls++;return empty();},f.signRecord(),config,hash(config)),/DENY: parser evidence convergence mismatch: incompatible configuration/);
  assert.equal(replacements,0);assert.equal(calls,0);
 }finally{mod.requestedConfigurationDigest=original;}
});

test("transitive AST source verifier retains captured reference",()=>{
 const f=fixture(),baseline=run(f,empty);
 const mod=require("../security/v276-constitutional-source-integrity-gate");
 const original=mod.audit;let replacements=0,calls=0;
 try{
  mod.audit=()=>{replacements++;throw Error("replacement source verifier");};
  assert.deepEqual(run(f,empty),baseline);
  f.sources[0].source+=" ";
  assert.throws(()=>run(f,()=>{calls++;return empty();}),/DENY: source digest mismatch/);
  assert.equal(replacements,0);assert.equal(calls,0);
 }finally{mod.audit=original;}
});
test("transitive evidence source verifier retains captured reference",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim();
 const mod=require("../security/v276-constitutional-source-integrity-gate");
 const original=mod.audit;let replacements=0;
 try{
  mod.audit=()=>{replacements++;throw Error("replacement source verifier");};
  assert.deepEqual(f.verifyClaim(),baseline);
  f.f.sources[0].source+=" ";
  assert.throws(()=>f.verifyClaim(),/DENY: source digest mismatch/);
  assert.equal(replacements,0);
 }finally{mod.audit=original;}
});
test("transitive provenance evidence verifier retains captured reference",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim();
 const mod=require("../security/v277-static-import-evidence-binding");
 const original=mod.audit;let replacements=0;
 try{
  mod.audit=()=>{replacements++;throw Error("replacement evidence verifier");};
  assert.deepEqual(f.verifyClaim(),baseline);
  f.f.sources[0].source+=" ";
  assert.throws(()=>f.verifyClaim(),/DENY: source digest mismatch/);
  assert.equal(replacements,0);
 }finally{mod.audit=original;}
});
test("transitive AST evidence domain retains captured identity",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty();
 const baseline=run(f,parse);
 const mod=require("../security/v277-static-import-evidence-binding");
 const original=mod.DOMAIN;
 try{
  mod.DOMAIN="synthetic-alternate-domain";
  assert.deepEqual(run(f,parse),baseline);
 }finally{mod.DOMAIN=original;}
});

test("witness roster digest remains independent of witness ordering",()=>{
 const f=signedParserFixture(),provenance=require("../security/v278-independent-parser-provenance");
 assert.equal(provenance.roster(f.pins),f.record.witnessPin);
 assert.equal(provenance.roster([...f.pins].reverse()),f.record.witnessPin);
 assert.deepEqual(f.verifyClaim(f.claim,[...f.pins].reverse()),f.verifyClaim());
});
test("witness verification never invokes caller supplied second-pass map",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim(),pins=[...f.pins];let calls=0;
 pins.map=()=>{calls++;throw Error("unexpected second witness read");};
 assert.deepEqual(f.verifyClaim(f.claim,pins),baseline);
 assert.equal(calls,0);
});
test("witness verification does not accept substituted keys from a second-pass map",()=>{
 const f=signedParserFixture(),crypto=require("node:crypto"),provenance=require("../security/v278-independent-parser-provenance");
 const keys=f.pins.map(()=>crypto.generateKeyPairSync("ed25519"));
 const alternate=f.pins.map((p,i)=>({id:p.id,publicKeyPem:keys[i].publicKey.export({type:"spki",format:"pem"})}));
 const claim={record:{...f.record},signatures:alternate.map((p,i)=>({witnessId:p.id,signature:crypto.sign(null,provenance.payload(f.record),keys[i].privateKey).toString("base64")}))};
 const pins=[...f.pins];let calls=0;
 pins.map=fn=>{calls++;return alternate.map(fn);};
 assert.throws(()=>f.verifyClaim(claim,pins),/DENY: parser witness signature mismatch/);
 assert.equal(calls,0);
});

test("signed claim snapshot uses descriptor values rather than later property reads",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim();
 let reads=0;
 const record=new Proxy(f.claim.record,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
 assert.deepEqual(f.verifyClaim({...f.claim,record}),baseline);
 assert.equal(reads,0);
});
test("signed claim rejects accessor fields without executing getters",()=>{
 const f=signedParserFixture(),record={...f.claim.record};let reads=0;
 Object.defineProperty(record,"reportDigest",{enumerable:true,get(){reads++;return f.record.reportDigest;}});
 assert.throws(()=>f.verifyClaim({...f.claim,record}),/DENY: invalid provenance record/);
 assert.equal(reads,0);
});
test("signature snapshot uses captured descriptor values without later property reads",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim();let reads=0;
 const signatures=f.claim.signatures.map(s=>new Proxy(s,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}}));
 assert.deepEqual(f.verifyClaim({...f.claim,signatures}),baseline);
 assert.equal(reads,0);
});
test("signature array cannot substitute records through a custom iterator",()=>{
 const f=signedParserFixture(),signatures=[...f.claim.signatures];let calls=0;
 signatures[Symbol.iterator]=function*(){calls++;yield* f.claim.signatures;};
 signatures[0]={...signatures[0],signature:Buffer.alloc(64).toString("base64")};
 assert.throws(()=>f.verifyClaim({...f.claim,signatures}),/DENY: parser witness signature mismatch/);
 assert.equal(calls,0);
});
test("signed claim payload preserves canonical historical byte encoding",()=>{
 const f=signedParserFixture(),p=require("../security/v278-independent-parser-provenance"),r=f.record;
 const expected=Buffer.from(JSON.stringify([p.DOMAIN,"CLAIM",r.parser,r.version,r.parserDigest,r.configurationDigest,r.manifestDigest,r.reportDigest,r.witnessPin]));
 assert.deepEqual(p.payload(r),expected);
 assert.equal(f.verifyClaim().parserClaimDigest,hash(expected));
});

test("witness identity snapshot avoids later property reads",()=>{
 const f=signedParserFixture(),baseline=f.verifyClaim();let reads=0;
 const pins=f.pins.map(p=>new Proxy(p,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}}));
 assert.deepEqual(f.verifyClaim(f.claim,pins),baseline);
 assert.equal(reads,0);
});
test("witness identity accessor is denied without executing getter",()=>{
 const f=signedParserFixture(),pins=f.pins.map(p=>({...p}));let reads=0;
 Object.defineProperty(pins[0],"id",{enumerable:true,get(){reads++;return f.pins[0].id;}});
 assert.throws(()=>f.verifyClaim(f.claim,pins),/DENY: invalid provenance record/);
 assert.equal(reads,0);
});
test("witness public key accessor is denied without executing getter",()=>{
 const f=signedParserFixture(),pins=f.pins.map(p=>({...p}));let reads=0;
 Object.defineProperty(pins[0],"publicKeyPem",{enumerable:true,get(){reads++;return f.pins[0].publicKeyPem;}});
 assert.throws(()=>f.verifyClaim(f.claim,pins),/DENY: invalid provenance record/);
 assert.equal(reads,0);
});
test("witness descriptor snapshot preserves historical roster digest encoding",()=>{
 const f=signedParserFixture(),crypto=require("node:crypto"),p=require("../security/v278-independent-parser-provenance");
 const rows=f.pins.map(w=>[w.id,hash(crypto.createPublicKey(w.publicKeyPem).export({type:"spki",format:"der"}))]).sort((a,b)=>a[0]<b[0]?-1:1);
 assert.equal(p.roster(f.pins),hash(JSON.stringify([p.DOMAIN,"ROSTER",rows])));
 assert.equal(p.roster(f.pins),f.record.witnessPin);
});

for(const kind of ["witness","signature"]){
 function pairFixture(){
  const f=signedParserFixture(),pair=kind==="witness"?[...f.pins]:[...f.claim.signatures];
  const check=values=>kind==="witness"?f.verifyClaim(f.claim,values):f.verifyClaim({...f.claim,signatures:values});
  return {f,pair,check};
 }
 test(kind+" pair rejects accessor position without invoking getter",()=>{
  const {pair,check}=pairFixture(),original=pair[0];let reads=0;
  Object.defineProperty(pair,"0",{enumerable:true,get(){reads++;return original;}});
  assert.throws(()=>check(pair),/DENY: invalid provenance array position/);
  assert.equal(reads,0);
 });
 test(kind+" pair rejects missing own position",()=>{
  const {pair,check}=pairFixture();delete pair[0];
  assert.throws(()=>check(pair),/DENY: invalid provenance array position/);
 });
 test(kind+" pair rejects inherited position without invoking getter",()=>{
  const {pair,check}=pairFixture(),original=pair[0];let reads=0;
  delete pair[0];
  const proto=Object.create(Array.prototype);
  Object.defineProperty(proto,"0",{enumerable:true,get(){reads++;return original;}});
  Object.setPrototypeOf(pair,proto);
  assert.throws(()=>check(pair),/DENY: invalid provenance array position/);
  assert.equal(reads,0);
 });
 test(kind+" pair rejects nonenumerable own position",()=>{
  const {pair,check}=pairFixture();
  Object.defineProperty(pair,"0",{enumerable:false});
  assert.throws(()=>check(pair),/DENY: invalid provenance array position/);
 });
 test(kind+" pair snapshots length and positions without ordinary property reads",()=>{
  const {pair,check}=pairFixture(),baseline=check(pair);let reads=0;
  const wrapped=new Proxy(pair,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
  assert.deepEqual(check(wrapped),baseline);
  assert.equal(reads,0);
 });
}

function sourceDescriptorFixture(){
 const f=twoModules(),gate=require("../security/v276-constitutional-source-integrity-gate");
 const check=()=>gate.audit(root,f.manifest,f.sources,f.pin);
 return {f,check};
}
for(const kind of ["manifest","sources","dependencies"]){
 function collection(f){return kind==="dependencies"?f.manifest[0].dependencies:f[kind];}
 function replace(f,v){if(kind==="dependencies")f.manifest[0].dependencies=v;else f[kind]=v;}
 const error=kind==="dependencies"?/DENY: invalid or duplicate module declaration/:/DENY: invalid module inventory/;
 test("v276 "+kind+" rejects accessor positions without executing getter",()=>{
  const {f,check}=sourceDescriptorFixture(),a=collection(f),original=a[0];let reads=0;
  Object.defineProperty(a,"0",{enumerable:true,get(){reads++;return original;}});
  assert.throws(check,error);assert.equal(reads,0);
 });
 test("v276 "+kind+" rejects inherited positions",()=>{
  const {f,check}=sourceDescriptorFixture(),a=collection(f),original=a[0];let reads=0;
  delete a[0];const proto=Object.create(Array.prototype);
  Object.defineProperty(proto,"0",{enumerable:true,get(){reads++;return original;}});
  Object.setPrototypeOf(a,proto);assert.throws(check,error);assert.equal(reads,0);
 });
 test("v276 "+kind+" rejects nonenumerable positions",()=>{
  const {f,check}=sourceDescriptorFixture();
  Object.defineProperty(collection(f),"0",{enumerable:false});assert.throws(check,error);
 });
 test("v276 "+kind+" snapshots descriptors without ordinary reads",()=>{
  const {f,check}=sourceDescriptorFixture(),baseline=check();let reads=0;
  replace(f,new Proxy(collection(f),{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}}));
  assert.deepEqual(check(),baseline);assert.equal(reads,0);
 });
}
for(const [kind,field] of [["manifest","sha256"],["sources","source"]]){
 test("v276 "+kind+" rejects record accessor without getter execution",()=>{
  const {f,check}=sourceDescriptorFixture(),r=f[kind][0],original=r[field];let reads=0;
  Object.defineProperty(r,field,{enumerable:true,get(){reads++;return original;}});
  assert.throws(check,/DENY: invalid manifest record/);assert.equal(reads,0);
 });
 test("v276 "+kind+" uses record descriptor values without ordinary reads",()=>{
  const {f,check}=sourceDescriptorFixture(),baseline=check();let reads=0;
  f[kind][0]=new Proxy(f[kind][0],{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
  assert.deepEqual(check(),baseline);assert.equal(reads,0);
 });
}
test("v276 descriptor snapshot preserves canonical manifest digest and deny authority",()=>{
 const {f,check}=sourceDescriptorFixture(),v=check();
 assert.equal(v.manifestDigest,f.pin);assert.equal(v.modulesChecked,2);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
});

function handoffFixture(){
 const f=twoModules(),source=require("../security/v276-constitutional-source-integrity-gate"),evidence=require("../security/v277-static-import-evidence-binding");
 const reports=f.manifest.map(m=>({name:m.name,sourceDigest:m.sha256,imports:[...m.dependencies],dynamicImports:0,unsupportedSyntax:0}));
 const pin=hash(JSON.stringify([evidence.DOMAIN,f.pin,[...reports].sort((a,b)=>a.name<b.name?-1:1)]));
 const snapshot=()=>source.auditSnapshot(root,f.manifest,f.sources,f.pin);
 const check=()=>evidence.audit(root,f.manifest,f.sources,f.pin,reports,pin);
 return {f,source,evidence,reports,pin,snapshot,check};
}
test("v276 handoff preserves legacy report contract and canonical digest",()=>{
 const {f,source,snapshot}=handoffFixture(),v=snapshot();
 assert.deepEqual(v.report,source.audit(root,f.manifest,f.sources,f.pin));
 assert.equal(hash(JSON.stringify([source.DOMAIN,root,v.manifest])),f.pin);
 assert.deepEqual(v.manifest.map(m=>m.name),[root,"v901-child.js"]);
});
test("v276 verified manifest handoff is detached and deeply frozen",()=>{
 const {f,snapshot}=handoffFixture(),v=snapshot(),before=JSON.stringify(v);
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.report));assert.ok(Object.isFrozen(v.manifest));
 for(const m of v.manifest){assert.ok(Object.isFrozen(m));assert.ok(Object.isFrozen(m.dependencies));}
 assert.throws(()=>v.manifest[0].dependencies.push("v999-other.js"),TypeError);
 f.manifest[0].dependencies.length=0;f.manifest[0].sha256="0".repeat(64);f.sources[0].source="changed";
 assert.equal(JSON.stringify(v),before);
});
test("v277 handoff never reads original manifest through ordinary property access",()=>{
 const {f,check}=handoffFixture(),baseline=check();let reads=0;
 const wrap=x=>new Proxy(x,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
 f.manifest=wrap(f.manifest.map(m=>wrap({...m,dependencies:wrap(m.dependencies)})));
 assert.deepEqual(check(),baseline);assert.equal(reads,0);
});
test("v277 handoff ignores caller supplied manifest map",()=>{
 const {f,check}=handoffFixture(),baseline=check();let calls=0;
 f.manifest.map=()=>{calls++;throw Error("unexpected manifest reread");};
 assert.deepEqual(check(),baseline);assert.equal(calls,0);
});
test("v277 handoff retains captured auditSnapshot reference",()=>{
 const {f,source,check}=handoffFixture(),baseline=check(),original=source.auditSnapshot;let calls=0;
 try{
  source.auditSnapshot=()=>{calls++;throw Error("replacement snapshot verifier");};
  assert.deepEqual(check(),baseline);
  f.sources[0].source+=" ";assert.throws(check,/DENY: source digest mismatch/);
  assert.equal(calls,0);
 }finally{source.auditSnapshot=original;}
});
test("v277 handoff rejects report dependency substitution despite caller manifest map",()=>{
 const {f,reports,evidence,check}=handoffFixture();let calls=0;
 reports[0].imports=[];
 const alternate=f.manifest.map(m=>({...m,dependencies:[]}));
 f.manifest.map=fn=>{calls++;return alternate.map(fn);};
 const forgedPin=hash(JSON.stringify([evidence.DOMAIN,f.pin,[...reports].sort((a,b)=>a.name<b.name?-1:1)]));
 assert.throws(()=>evidence.audit(root,f.manifest,f.sources,f.pin,reports,forgedPin),/DENY: declared import mismatch/);
 assert.equal(calls,0);
});
test("v277 handoff preserves historical report digest and denies authorization",()=>{
 const {f,pin,check}=handoffFixture(),v=check();
 assert.equal(v.manifestDigest,f.pin);assert.equal(v.reportDigest,pin);assert.equal(v.parserReportsChecked,2);
 assert.equal(v.authorization,"DENY");assert.equal(v.executionAllowed,false);assert.equal(v.releaseAllowed,false);
});

for(const kind of ["reports","imports"]){
 const collection=x=>kind==="reports"?x.reports:x.reports[0].imports;
 const error=kind==="reports"?/DENY: incomplete parser report coverage/:/DENY: invalid import report/;
 test("v277 "+kind+" rejects accessor positions without invoking getter",()=>{
  const x=handoffFixture(),a=collection(x),original=a[0];let reads=0;
  Object.defineProperty(a,"0",{enumerable:true,get(){reads++;return original;}});
  assert.throws(x.check,error);assert.equal(reads,0);
 });
 test("v277 "+kind+" rejects inherited positions",()=>{
  const x=handoffFixture(),a=collection(x),original=a[0];let reads=0;
  delete a[0];const proto=Object.create(Array.prototype);
  Object.defineProperty(proto,"0",{enumerable:true,get(){reads++;return original;}});
  Object.setPrototypeOf(a,proto);assert.throws(x.check,error);assert.equal(reads,0);
 });
 test("v277 "+kind+" rejects nonenumerable positions",()=>{
  const x=handoffFixture();Object.defineProperty(collection(x),"0",{enumerable:false});assert.throws(x.check,error);
 });
 test("v277 "+kind+" ignores caller supplied iterator",()=>{
  const x=handoffFixture(),baseline=x.check();let calls=0;
  collection(x)[Symbol.iterator]=function*(){calls++;throw Error("unexpected iterator");};
  assert.deepEqual(x.check(),baseline);assert.equal(calls,0);
 });
 test("v277 "+kind+" snapshots descriptors without ordinary reads",()=>{
  const x=handoffFixture(),baseline=x.check();let reads=0;
  const wrapped=new Proxy(collection(x),{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
  if(kind==="imports")x.reports[0].imports=wrapped;
  const result=kind==="reports"?x.evidence.audit(root,x.f.manifest,x.f.sources,x.f.pin,wrapped,x.pin):x.check();
  assert.deepEqual(result,baseline);assert.equal(reads,0);
 });
}
for(const field of ["name","sourceDigest","imports","dynamicImports","unsupportedSyntax"]){
 test("v277 rejects "+field+" accessor without executing getter",()=>{
  const x=handoffFixture(),r=x.reports[0],original=r[field];let reads=0;
  Object.defineProperty(r,field,{enumerable:true,get(){reads++;return original;}});
  assert.throws(x.check,/DENY: invalid parser evidence record/);assert.equal(reads,0);
 });
}
test("v277 evidence record snapshots avoid ordinary property reads",()=>{
 const x=handoffFixture(),baseline=x.check();let reads=0;
 x.reports[0]=new Proxy(x.reports[0],{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
 assert.deepEqual(x.check(),baseline);assert.equal(reads,0);
});
test("v277 descriptor evidence preserves canonical digest under report reordering",()=>{
 const x=handoffFixture(),baseline=x.check();x.reports.reverse();
 assert.deepEqual(x.check(),baseline);assert.equal(baseline.reportDigest,x.pin);
 assert.equal(baseline.authorization,"DENY");assert.equal(baseline.executionAllowed,false);assert.equal(baseline.releaseAllowed,false);
});

test("v276 verified sources are detached frozen and retain verified input order",()=>{
 const {f,snapshot}=handoffFixture();f.sources.reverse();const v=snapshot(),before=JSON.stringify(v.sources);
 assert.ok(Object.isFrozen(v.sources));assert.equal(v.sources[0].name,"v901-child.js");
 for(const s of v.sources){assert.ok(Object.isFrozen(s));assert.equal(hash(s.source),v.manifest.find(m=>m.name===s.name).sha256);}
 f.sources[0].source="changed";f.sources.pop();assert.equal(JSON.stringify(v.sources),before);
 assert.throws(()=>v.sources[0].source="replacement",TypeError);
});
test("v280 direct handoff avoids ordinary reads of original inventory",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty(),baseline=run(f,parse);let reads=0;
 const wrap=x=>new Proxy(x,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
 f.manifest=wrap(f.manifest.map(m=>wrap({...m,dependencies:wrap(m.dependencies)})));
 f.sources=wrap(f.sources.map(wrap));
 assert.deepEqual(run(f,parse),baseline);assert.equal(reads,0);
});
test("v280 direct handoff ignores caller inventory map methods",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty(),baseline=run(f,parse);let calls=0;
 f.manifest.map=f.sources.map=()=>{calls++;throw Error("unexpected inventory map");};
 assert.deepEqual(run(f,parse),baseline);assert.equal(calls,0);
});
test("v280 direct handoff captures each source field descriptor once",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty(),baseline=run(f,parse);let reads=0;
 f.sources=f.sources.map(s=>new Proxy(s,{getOwnPropertyDescriptor(target,key){if(key==="source")reads++;return Reflect.getOwnPropertyDescriptor(target,key);}}));
 assert.deepEqual(run(f,parse),baseline);assert.equal(reads,2);
});
test("v280 direct handoff retains captured auditSnapshot verifier",()=>{
 const f=twoModules(),parse=src=>src.startsWith("require")?childImport():empty(),baseline=run(f,parse);
 const gate=require("../security/v276-constitutional-source-integrity-gate"),original=gate.auditSnapshot;let calls=0,parses=0;
 try{gate.auditSnapshot=()=>{calls++;throw Error("unexpected replacement");};
 assert.deepEqual(run(f,parse),baseline);f.sources[0].source+=" ";
 assert.throws(()=>run(f,()=>{parses++;return empty();}),/DENY: source digest mismatch/);
 assert.equal(calls,0);assert.equal(parses,0);
 }finally{gate.auditSnapshot=original;}
});
test("v280 direct handoff rejects source accessor before parser invocation",()=>{
 const f=twoModules(),original=f.sources[0].source;let reads=0,parses=0;
 Object.defineProperty(f.sources[0],"source",{enumerable:true,get(){reads++;return original;}});
 assert.throws(()=>run(f,()=>{parses++;return empty();}),/DENY: invalid manifest record/);
 assert.equal(reads,0);assert.equal(parses,0);
});

test("unified snapshot captures original source descriptors once across both verification branches",()=>{
 const x=signedParserFixture(),baseline=x.verifyUnified();let reads=0;
 x.f.sources=x.f.sources.map(s=>new Proxy(s,{getOwnPropertyDescriptor(target,key){if(key==="source")reads++;return Reflect.getOwnPropertyDescriptor(target,key);}}));
 assert.deepEqual(x.verifyUnified(),baseline);assert.equal(reads,2);
});
test("unified snapshot never performs ordinary reads on original inventory",()=>{
 const x=signedParserFixture(),baseline=x.verifyUnified();let reads=0;
 const wrap=v=>new Proxy(v,{get(target,key,receiver){reads++;return Reflect.get(target,key,receiver);}});
 x.f.manifest=wrap(x.f.manifest.map(m=>wrap({...m,dependencies:wrap(m.dependencies)})));
 x.f.sources=wrap(x.f.sources.map(wrap));
 assert.deepEqual(x.verifyUnified(),baseline);assert.equal(reads,0);
});
test("unified snapshot cannot be replaced by a later source descriptor value",()=>{
 const x=signedParserFixture(),baseline=x.verifyUnified();let reads=0;
 x.f.sources[0]=new Proxy(x.f.sources[0],{getOwnPropertyDescriptor(target,key){
  const d=Reflect.getOwnPropertyDescriptor(target,key);
  if(key==="source"&&++reads>1)return {...d,value:"substituted source"};
  return d;
 }});
 assert.deepEqual(x.verifyUnified(),baseline);assert.equal(reads,1);
});
test("unified snapshot isolates original inventory from signed claim descriptor side effects",()=>{
 const x=signedParserFixture(),baseline=x.verifyUnified(),original=x.claim.record;let reads=0;
 const claim={...x.claim,record:new Proxy(original,{getOwnPropertyDescriptor(target,key){
  if(key==="parser"){reads++;x.f.sources[1].source="changed";x.f.manifest[0].dependencies.length=0;}
  return Reflect.getOwnPropertyDescriptor(target,key);
 }})};
 assert.deepEqual(x.verifyUnified(undefined,claim),baseline);assert.ok(reads>0);
});
test("unified snapshot rejects original source tampering before parser execution",()=>{
 const x=signedParserFixture();let calls=0;x.f.sources[0].source+=" ";
 assert.throws(()=>x.verifyUnified(()=>{calls++;return empty();}),/DENY: source digest mismatch/);assert.equal(calls,0);
});
test("unified snapshot rejects accessor source before parser execution without invoking getter",()=>{
 const x=signedParserFixture(),original=x.f.sources[0].source;let reads=0,calls=0;
 Object.defineProperty(x.f.sources[0],"source",{enumerable:true,get(){reads++;return original;}});
 assert.throws(()=>x.verifyUnified(()=>{calls++;return empty();}),/DENY: invalid manifest record/);
 assert.equal(reads,0);assert.equal(calls,0);
});
test("unified snapshot retains captured v276 verifier and historical convergence digest",()=>{
 const x=signedParserFixture(),baseline=x.verifyUnified(),source=require("../security/v276-constitutional-source-integrity-gate"),original=source.auditSnapshot;let calls=0;
 try{source.auditSnapshot=()=>{calls++;throw Error("unexpected replacement");};
 assert.deepEqual(x.verifyUnified(),baseline);assert.equal(calls,0);
 assert.equal(baseline.authorization,"DENY");assert.equal(baseline.executionAllowed,false);assert.equal(baseline.releaseAllowed,false);
 }finally{source.auditSnapshot=original;}
});
