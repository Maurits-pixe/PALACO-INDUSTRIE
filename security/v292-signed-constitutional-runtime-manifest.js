"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const provenance=require("./v291-constitutional-runtime-provenance");
const runtime=require("./v291-verified-constitutional-archive-runtime");
const DOMAIN="PALACO-INDUSTRIE/v292/signed-constitutional-runtime-manifest/1";
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid record");}
function roster(pins,forbidden){
 if(!Array.isArray(pins)||pins.length!==2||!Array.isArray(forbidden))deny("invalid signer roster");
 const keys=new Map(),blocked=new Set(forbidden.map(digest)),rows=[];
 for(const p of pins){exact(p,["id","publicKeyPem"]);if(typeof p.id!=="string"||!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>2000)deny("invalid runtime signer");
 const k=createPublicKey(p.publicKeyPem),fp=hash(k.export({type:"spki",format:"der"}));
 if(k.asymmetricKeyType!=="ed25519"||k.export({type:"spki",format:"pem"}).toString()!==p.publicKeyPem||keys.has(p.id)||blocked.has(fp))deny("non-independent runtime signer");
 blocked.add(fp);keys.set(p.id,k);rows.push([p.id,p.publicKeyPem]);}
 rows.sort((a,b)=>a[0]<b[0]?-1:1);
 return {keys,digest:hash(JSON.stringify([DOMAIN,"ROSTER",rows,[...new Set(forbidden)].sort()]))};
}
function rosterDigest(pins,forbidden=[]){return roster(pins,forbidden).digest;}
function genesis(pin){return hash(JSON.stringify([DOMAIN,"GENESIS",digest(pin)]));}
function payload(r){exact(r,["generation","previous","commit","manifestDigest","rosterDigest"]);
 if(!Number.isSafeInteger(r.generation)||r.generation<1||r.generation>1000||typeof r.commit!=="string"||!/^[a-f0-9]{40}$/.test(r.commit))deny("invalid generation or commit");
 return Buffer.from(JSON.stringify([DOMAIN,"MANIFEST",r.generation,digest(r.previous),r.commit,digest(r.manifestDigest),digest(r.rosterDigest)]));}
function recordDigest(s){return hash(JSON.stringify([DOMAIN,"SIGNED",payload(s.record).toString("base64"),s.signatures.map(x=>[x.signerId,x.signature]).sort((a,b)=>a[0]<b[0]?-1:1)]));}
function verifyManifest(chain,manifest,pins,forbidden,rosterPin,terminalPin,expectedGeneration,expectedCommit){
 const p=roster(pins,forbidden);
 if(p.digest!==rosterPin)deny("runtime signer anchor mismatch");
 digest(terminalPin);
 if(!Array.isArray(chain)||chain.length<1||chain.length>1000||chain.length!==expectedGeneration)deny("runtime generation mismatch");
 let previous=genesis(rosterPin);
 for(let i=0;i<chain.length;i++){
 const s=chain[i];exact(s,["record","signatures"]);const r=s.record,bytes=payload(r);
 if(r.generation!==i+1||r.previous!==previous||r.rosterDigest!==rosterPin)deny("runtime succession mismatch");
 if(!Array.isArray(s.signatures)||s.signatures.length!==2)deny("two runtime signatures required");
 const seen=new Set();
 for(const x of s.signatures){exact(x,["signerId","signature"]);if(!p.keys.has(x.signerId)||seen.has(x.signerId)||typeof x.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(x.signature))deny("invalid runtime signature");
 const b=Buffer.from(x.signature,"base64");if(b.length!==64||b.toString("base64")!==x.signature||!verify(null,bytes,p.keys.get(x.signerId),b))deny("runtime signature mismatch");seen.add(x.signerId);}
 previous=recordDigest(s);
 }
 const last=chain[chain.length-1].record;
 if(previous!==terminalPin||last.commit!==expectedCommit||last.manifestDigest!==provenance.manifestDigest(manifest))deny("runtime terminal binding mismatch");
 return Object.freeze({generation:last.generation,commit:last.commit,manifestDigest:last.manifestDigest,terminalPin,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
function auditSignedRuntime(args,gate,timeoutMs=30000){
 exact(gate,["chain","manifest","pins","forbidden","rosterPin","terminalPin","expectedGeneration","expectedCommit"]);
 // Snapshot the signed data before verification and execution; anchors must
 // originate outside this process, not from local candidate measurement.
 const g=structuredClone(gate);
 if(!Array.isArray(args)||args.length!==11)deny("invalid recovery audit request");
 const q=structuredClone(args);
 const roles=[...q[1].runtimePins,...q[1].reviewers,...q[1].signers,...q[6],...q[5].flatMap(b=>[...b.attestors,...b.custodians])];
 const forbidden=new Set([...q[1].forbidden,...q[1].runtimeForbidden,...q[5].flatMap(b=>[...b.p.forbidden,...b.p.runtimeForbidden])]);
 const roleKeys=new Set(roles.map(k=>hash(createPublicKey(k.publicKeyPem).export({type:"spki",format:"der"}))));
 for(const k of g.pins){
 const fp=hash(createPublicKey(k.publicKeyPem).export({type:"spki",format:"der"}));
 if(roles.some(r=>r.id===k.id))deny("non-independent recovery runtime signer: ROLE_ID_CONFLICT");
 if(roleKeys.has(fp))deny("non-independent recovery runtime signer: ROLE_KEY_CONFLICT");
 if(forbidden.has(fp))deny("non-independent recovery runtime signer: FORBIDDEN_KEY");
 }
 const checked=verifyManifest(g.chain,g.manifest,g.pins,g.forbidden,g.rosterPin,g.terminalPin,g.expectedGeneration,g.expectedCommit);
 const v=runtime.auditVerified(q,g.manifest,checked.manifestDigest,timeoutMs);
 return Object.freeze({...v,runtimeSignaturesVerified:true,independentRuntimeOrganizationsVerified:false,runtimeGeneration:checked.generation,runtimeCommit:checked.commit,runtimeTerminalPin:checked.terminalPin,gitHubCommitIndependentlyVerified:false,externalRuntimeAnchorAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,rosterDigest,genesis,payload,recordDigest,verifyManifest,auditSignedRuntime};
