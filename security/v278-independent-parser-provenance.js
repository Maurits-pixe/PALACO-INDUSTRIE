"use strict";
const {createHash,createPublicKey,verify}=require("node:crypto");
const {audit: auditEvidence}=require("./v277-static-import-evidence-binding");
const DOMAIN="PALACO-INDUSTRIE/v278/parser-provenance/1";
function deny(s){throw Error("DENY: "+s);}
function hash(s){return createHash("sha256").update(s).digest("hex");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid provenance digest");return x;}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!d.enumerable||!("value" in d);}))deny("invalid provenance record");}
function snapshotPair(input,fields,countError){
 if(!Array.isArray(input))deny(countError);
 const length=Object.getOwnPropertyDescriptor(input,"length");
 if(!length||!("value" in length)||length.value!==2)deny(countError);
 const copy=[];
 for(let i=0;i<2;i++){
  const d=Object.getOwnPropertyDescriptor(input,String(i));
  if(!d||!d.enumerable||!("value" in d))deny("invalid provenance array position");
  copy.push(snapshotRecord(d.value,fields));
 }
 return Object.freeze(copy);
}
function verifiedRoster(pins){
 const witnesses=snapshotPair(pins,["id","publicKeyPem"],"two parser witnesses required");
 const ids=new Set(),keys=new Set(),rows=[],verificationKeys=new Map();
 for(let i=0;i<2;i++){const p=witnesses[i];if(typeof p.id!=="string"||!/^[A-Za-z0-9._-]{1,64}$/.test(p.id)||ids.has(p.id)||typeof p.publicKeyPem!=="string"||p.publicKeyPem.length>4096)deny("invalid witness identity");
 const k=createPublicKey(p.publicKeyPem);if(k.asymmetricKeyType!=="ed25519")deny("invalid witness key type");const fp=hash(k.export({type:"spki",format:"der"}));if(keys.has(fp))deny("duplicate witness key");keys.add(fp);ids.add(p.id);rows.push([p.id,fp]);verificationKeys.set(p.id,k);}
 return {digest:hash(JSON.stringify([DOMAIN,"ROSTER",rows.sort((a,b)=>a[0]<b[0]?-1:1)])),verificationKeys};
}
function roster(pins){return verifiedRoster(pins).digest;}
const CLAIM_FIELDS=Object.freeze(["parser","version","parserDigest","configurationDigest","manifestDigest","reportDigest","witnessPin"]);
function snapshotRecord(record,fields){
 exact(record,fields);
 const copy={};
 for(const field of fields){const d=Object.getOwnPropertyDescriptor(record,field);if(!d||!d.enumerable||!("value" in d)||typeof d.value!=="string")deny("invalid provenance record");copy[field]=d.value;}
 return Object.freeze(copy);
}
function payload(record){return encodeClaim(snapshotRecord(record,CLAIM_FIELDS));}
function encodeClaim(r){
 if(typeof r.parser!=="string"||!/^[A-Za-z0-9._-]{1,80}$/.test(r.parser)||typeof r.version!=="string"||!/^[A-Za-z0-9.+-]{1,80}$/.test(r.version))deny("invalid parser identity");
 return Buffer.from(JSON.stringify([DOMAIN,"CLAIM",r.parser,r.version,hex(r.parserDigest),hex(r.configurationDigest),hex(r.manifestDigest),hex(r.reportDigest),hex(r.witnessPin)]));
}
// Verifies supplied parser bytes and signed claims, never executes parser code.
function audit(root,manifest,sources,manifestPin,reports,reportPin,parserBytes,configurationBytes,expectedParserDigest,expectedConfigurationDigest,pins,witnessPin,claim){
 if(!Buffer.isBuffer(parserBytes)||parserBytes.length<1||parserBytes.length>16000000||!Buffer.isBuffer(configurationBytes)||configurationBytes.length<1||configurationBytes.length>1000000)deny("invalid parser artifact budget");
 const pd=hash(Buffer.from(parserBytes)),cd=hash(Buffer.from(configurationBytes));
 if(pd!==hex(expectedParserDigest)||cd!==hex(expectedConfigurationDigest))deny("parser artifact anchor mismatch");
 const verifiedWitnesses=verifiedRoster(pins);
 if(verifiedWitnesses.digest!==hex(witnessPin))deny("parser witness anchor mismatch");
 const v=auditEvidence(root,manifest,sources,manifestPin,reports,reportPin);
 exact(claim,["record","signatures"]);
 const recordDescriptor=Object.getOwnPropertyDescriptor(claim,"record"),signatureDescriptor=Object.getOwnPropertyDescriptor(claim,"signatures");
 if(!recordDescriptor||!signatureDescriptor||!("value" in recordDescriptor)||!("value" in signatureDescriptor)||!recordDescriptor.enumerable||!signatureDescriptor.enumerable)deny("invalid provenance record");
 const r=snapshotRecord(recordDescriptor.value,CLAIM_FIELDS),b=encodeClaim(r);
 const signatures=signatureDescriptor.value;
 if(r.parserDigest!==pd||r.configurationDigest!==cd||r.manifestDigest!==v.manifestDigest||r.reportDigest!==v.reportDigest||r.witnessPin!==witnessPin)deny("parser claim binding mismatch");
 const signatureSnapshot=snapshotPair(signatures,["witnessId","signature"],"two parser signatures required");
 const keys=verifiedWitnesses.verificationKeys,seen=new Set();
 for(let i=0;i<2;i++){const s=signatureSnapshot[i];if(!keys.has(s.witnessId)||seen.has(s.witnessId)||typeof s.signature!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(s.signature))deny("invalid parser witness signature");
 const sig=Buffer.from(s.signature,"base64");if(sig.length!==64||sig.toString("base64")!==s.signature||!verify(null,b,keys.get(s.witnessId),sig))deny("parser witness signature mismatch");seen.add(s.witnessId);}
 return Object.freeze({...v,verdict:"SIGNED_PARSER_PROVENANCE_CLAIMS_ONLY",parserDigest:pd,configurationDigest:cd,parserClaimDigest:hash(b),parserWitnessSignaturesChecked:2,parserArtifactBytesVerified:true,parserProvenanceVerified:false,actualImportsIndependentlyParsed:false,externalAnchorIndependentlyAuthenticated:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,roster,payload,audit};
