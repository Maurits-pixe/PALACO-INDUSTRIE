"use strict";
const fs=require("node:fs");
const {createHash}=require("node:crypto");
const runtime=require("./v245-isolated-archive-audit-runtime");
const attest=require("./v237-independent-quarantine-checkpoint-attestation");
try{
 const chunks=[];let total=0;const buffer=Buffer.alloc(65536);
 for(;;){const n=fs.readSync(0,buffer,0,buffer.length,null);if(!n)break;total+=n;if(total>runtime.MAX_INPUT)throw Error("input limit");chunks.push(Buffer.from(buffer.subarray(0,n)));}
 const bytes=Buffer.concat(chunks),r=JSON.parse(bytes.toString("utf8"));
 if(!r||Object.keys(r).sort().join(",")!=="args,domain,nonce"||r.domain!==runtime.DOMAIN||typeof r.nonce!=="string"||!/^[a-f0-9]{64}$/.test(r.nonce)||!Array.isArray(r.args)||r.args.length!==13)throw Error("invalid request");
 const a=attest.auditAttestedQuarantine(...r.args);
 const result={authorization:a.authorization,digest:a.digest,executionAllowed:a.executionAllowed,historicalPrefixesChecked:a.historicalPrefixesChecked,historicalWitnessSignaturesReverified:a.historicalWitnessSignaturesReverified,incidentsChecked:a.incidentsChecked,releaseAllowed:a.releaseAllowed};
 const requestDigest=createHash("sha256").update(bytes).digest("hex");
 process.stdout.write(JSON.stringify({domain:runtime.DOMAIN,nonce:r.nonce,requestDigest,result,binding:runtime.binding(requestDigest,r.nonce,result)}));
}catch{process.stderr.write("archive audit rejected\n");process.exitCode=1;}
