"use strict";
const {createHash}=require("node:crypto");
const integrity=require("./v274-consolidated-constitutional-evidence-integrity");
const DOMAIN="PALACO-INDUSTRIE/v275/evidence-dependency-audit/1";
function deny(s){throw Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
// Validate plain input graph before structured cloning or cryptographic processing.
// Repeated references are permitted; cycles, accessors and hidden fields are not.
function inspect(root){
 const active=new Set(),done=new Set();let nodes=0,edges=0,bytes=0;
 function visit(x,depth){
 if(depth>32||++edges>200000)deny("evidence graph budget exceeded");
 if(x===null||typeof x==="boolean"||typeof x==="number"){if(typeof x==="number"&&!Number.isSafeInteger(x))deny("invalid evidence number");return;}
 if(typeof x==="string"){bytes+=Buffer.byteLength(x);if(bytes>64000000)deny("evidence string budget exceeded");return;}
 if(typeof x!=="object")deny("invalid evidence value");
 if(active.has(x))deny("cyclic evidence dependency");
 if(done.has(x))return;
 if(++nodes>50000)deny("evidence node budget exceeded");
 const array=Array.isArray(x),proto=Object.getPrototypeOf(x);
 if(proto!==(array?Array.prototype:Object.prototype))deny("invalid evidence prototype");
 active.add(x);
 const keys=Reflect.ownKeys(x);
 if(array&&(x.length>10000||keys.length!==x.length+1))deny("invalid evidence array");
 for(const k of keys){
 if(array&&k==="length")continue;
 if(typeof k!=="string"||(array&&(!/^(0|[1-9][0-9]*)$/.test(k)||Number(k)>=x.length)))deny("invalid evidence field");
 const d=Object.getOwnPropertyDescriptor(x,k);
 if(!d||!d.enumerable||!("value" in d))deny("invalid evidence descriptor");
 bytes+=Buffer.byteLength(k);if(bytes>64000000)deny("evidence string budget exceeded");
 visit(d.value,depth+1);
 }
 active.delete(x);done.add(x);
 }
 visit(root,0);return Object.freeze({nodes,edges,bytes});
}
const unresolved=Object.freeze(["ATOMIC_CROSS_REGISTRY_SNAPSHOT","INDEPENDENT_EXTERNAL_ANCHOR_AUTHENTICATION","ACTUAL_EXTERNAL_RETENTION","HISTORICAL_ARTIFACT_BYTES","INDEPENDENT_HISTORICAL_DEADLINE"]);
function audit(input){
 inspect(input);
 const snapshot=structuredClone(input),graph=inspect(snapshot),v=integrity.audit(snapshot);
 if(v.authorization!=="DENY"||v.executionAllowed!==false||v.releaseAllowed!==false)deny("authority invariant failure");
 return Object.freeze({...v,dependencyAuditDigest:hash([DOMAIN,v.reportDigest,unresolved]),evidenceGraph:graph,cyclicEvidenceDependencies:false,unresolvedTrustConditions:unresolved,moduleDependencyGraphVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,inspect,audit};
