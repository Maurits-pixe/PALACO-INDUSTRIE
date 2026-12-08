"use strict";
const {createHash}=require("node:crypto");
const {MAX_BYTES}=require("./v221-independent-custody-challenge-response");
function deny(s){throw new Error("DENY: "+s);}
function validateResponseHeaders(res,challenge,custodianId){
 if(!res||res.statusCode!==200||res.httpVersion!=="1.1")deny("unexpected HTTP response");
 if(!Number.isSafeInteger(challenge.artifactBytes)||challenge.artifactBytes<1||challenge.artifactBytes>MAX_BYTES)deny("invalid expected size");
 if(!Array.isArray(res.rawHeaders)||res.rawHeaders.length%2||res.rawHeaders.length>128)deny("invalid raw headers");
 const h=new Map();
 for(let i=0;i<res.rawHeaders.length;i+=2){
 const name=res.rawHeaders[i],value=res.rawHeaders[i+1];
 if(typeof name!=="string"||typeof value!=="string"||!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)||/[\r\n\x00]/.test(value))deny("invalid header");
 const n=name.toLowerCase();
 if(h.has(n))deny("duplicate header");
 h.set(n,value);
 }
 for(const n of ["transfer-encoding","trailer","content-range","location","upgrade"])if(h.has(n))deny("ambiguous response framing");
 if(h.has("content-encoding")&&h.get("content-encoding")!=="identity")deny("encoded response");
 if(h.get("content-type")!=="application/octet-stream"||h.get("content-length")!==String(challenge.artifactBytes)||h.get("x-palaco-custodian")!==custodianId)deny("response header binding mismatch");
 const sig=h.get("x-palaco-signature");
 if(typeof sig!=="string"||!/^[A-Za-z0-9+/]{86}==$/.test(sig)||Buffer.from(sig,"base64").toString("base64")!==sig)deny("invalid response signature");
 return sig;
}
function createArtifactAccumulator(challenge){
 const expected=challenge.artifactBytes,digest=challenge.artifactDigest;
 if(!Number.isSafeInteger(expected)||expected<1||expected>MAX_BYTES||typeof digest!=="string"||!/^[a-f0-9]{64}$/.test(digest))deny("invalid artifact manifest");
 let size=0,done=false;const chunks=[],hash=createHash("sha256");
 function push(chunk){
 if(done)deny("artifact already finalized");
 if(!Buffer.isBuffer(chunk)||chunk.length>expected-size){done=true;deny("oversized or invalid response chunk");}
 const copy=Buffer.from(chunk);size+=copy.length;chunks.push(copy);hash.update(copy);
 }
 function finish(complete,trailers){
 if(done)deny("artifact already finalized");done=true;
 if(complete!==true||size!==expected||!Array.isArray(trailers)||trailers.length!==0)deny("truncated or ambiguous response");
 if(hash.digest("hex")!==digest)deny("artifact digest mismatch");
 return Buffer.concat(chunks,size);
 }
 return Object.freeze({push,finish});
}
module.exports={validateResponseHeaders,createArtifactAccumulator};
