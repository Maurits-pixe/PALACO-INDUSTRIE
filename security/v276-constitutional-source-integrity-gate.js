"use strict";
const {createHash}=require("node:crypto");
const DOMAIN="PALACO-INDUSTRIE/v276/source-integrity/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function name(x){if(typeof x!=="string"||!/^v[0-9]+-[a-z0-9-]+\.js$/.test(x))deny("invalid module name");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid manifest record");}
// Explicit dependency declarations, not a JavaScript parser or runtime loader.
function audit(root,manifest,sources,expectedManifestDigest){
 name(root);
 if(!Array.isArray(manifest)||manifest.length<1||manifest.length>256||!Array.isArray(sources)||sources.length!==manifest.length)deny("invalid module inventory");
 if(typeof expectedManifestDigest!=="string"||!/^[a-f0-9]{64}$/.test(expectedManifestDigest))deny("invalid manifest anchor");
 const map=new Map(),domains=new Set();let bytes=0;
 for(const m of manifest){
 exact(m,["name","sha256","dependencies","domain"]);name(m.name);
 if(map.has(m.name)||typeof m.sha256!=="string"||!/^[a-f0-9]{64}$/.test(m.sha256)||!Array.isArray(m.dependencies)||m.dependencies.length>64||typeof m.domain!=="string"||!/^PALACO-INDUSTRIE\/v[0-9]+\/[a-z0-9-]+\/1$/.test(m.domain)||domains.has(m.domain))deny("invalid or duplicate module declaration");
 const deps=m.dependencies.map(name);if(new Set(deps).size!==deps.length)deny("duplicate dependency");
 domains.add(m.domain);map.set(m.name,{name:m.name,sha256:m.sha256,dependencies:deps.sort(),domain:m.domain});
 }
 const canonical=[...map.values()].sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
 const manifestDigest=hash(JSON.stringify([DOMAIN,root,canonical]));
 if(manifestDigest!==expectedManifestDigest)deny("manifest anchor mismatch");
 const seen=new Set();
 for(const s of sources){
 exact(s,["name","source"]);const m=map.get(name(s.name));
 if(!m||seen.has(s.name)||typeof s.source!=="string")deny("missing or duplicate source");
 bytes+=Buffer.byteLength(s.source);if(bytes>16000000)deny("source budget exceeded");
 if(hash(s.source)!==m.sha256)deny("source digest mismatch");
 seen.add(s.name);
 }
 const active=new Set(),done=new Set();
 function visit(n){if(active.has(n))deny("cyclic module declaration");if(done.has(n))return;const m=map.get(n);if(!m)deny("missing declared dependency");active.add(n);for(const d of m.dependencies)visit(d);active.delete(n);done.add(n);}
 visit(root);if(done.size!==map.size)deny("unreachable module declaration");
 return Object.freeze({verdict:"ANCHORED_DECLARED_SOURCE_GRAPH_ONLY",manifestDigest,modulesChecked:done.size,sourceBytesChecked:bytes,declaredGraphAcyclic:true,actualImportsIndependentlyParsed:false,runtimeModuleIntegrityVerified:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,audit};
