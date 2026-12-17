"use strict";
const fs=require("node:fs"),{createHash}=require("node:crypto");
const audit=require("./v305-historical-constitutional-recovery-archive-replay");
const DOMAIN="PALACO-INDUSTRIE/v306/constitutional-recovery-archive-runtime/1";
function hash(x){return createHash("sha256").update(x).digest("hex");}
try{
 const chunks=[];let total=0;const b=Buffer.alloc(65536);
 for(;;){const n=fs.readSync(0,b,0,b.length,null);if(!n)break;total+=n;if(total>16777216)throw Error("input limit");chunks.push(Buffer.from(b.subarray(0,n)));}
 const input=Buffer.concat(chunks).toString("utf8"),q=JSON.parse(input);
 if(Object.keys(q).sort().join(",")!=="args,domain,nonce"||q.domain!==DOMAIN||!/^[a-f0-9]{64}$/.test(q.nonce)||!Array.isArray(q.args)||q.args.length!==11)throw Error("invalid request");
 const result=audit.auditArchives(...q.args),requestDigest=hash(input);
 process.stdout.write(JSON.stringify({domain:DOMAIN,nonce:q.nonce,requestDigest,result,binding:hash(JSON.stringify([DOMAIN,requestDigest,q.nonce,result]))}));
}catch{process.exitCode=1;}
