"use strict";
const fs=require("node:fs"),path=require("node:path"),os=require("node:os");
const {createHash}=require("node:crypto");
const DOMAIN="PALACO-INDUSTRIE/v261/recovery-runtime-provenance/1";
const FILES=Object.freeze(["v227-durable-network-incident-registry.js","v230-cross-registry-recovery-audit.js","v231-independent-signed-recovery-plan.js","v232-durable-recovery-proposal-registry.js","v233-historical-recovery-signature-audit.js","v234-signed-reviewer-succession.js","v235-independent-recovery-checkpoint-witness.js","v236-durable-witness-quarantine-registry.js","v237-independent-quarantine-checkpoint-attestation.js","v244-isolated-archive-snapshot.js","v245-archive-audit-worker.js","v245-isolated-archive-audit-runtime.js","v246-verified-archive-audit-runtime.js","v246-verified-runtime-provenance.js","v247-signed-runtime-manifest.js","v250-runtime-lease-ledger.js","v251-durable-lease-recovery-proposals.js","v252-historical-lease-recovery-replay.js","v253-recovery-checkpoint-quarantine.js","v254-independent-recovery-quarantine-attestation.js","v255-independent-recovery-quarantine-custody.js","v256-recovery-quarantine-archive-challenge.js","v257-durable-recovery-archive-challenge-registry.js","v258-historical-recovery-challenge-response-evidence.js","v259-independent-recovery-challenge-ledger-attestation.js","v260-historical-recovery-archive-replay.js","v261-recovery-archive-audit-worker.js"]);
const MAX_FILE=262144,MAX_TOTAL=2097152;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function manifestDigest(m){return hash(JSON.stringify([DOMAIN,m]));}
function validate(m,pin){
 if(!Array.isArray(m)||m.length!==FILES.length||typeof pin!=="string"||!/^[a-f0-9]{64}$/.test(pin))deny("invalid runtime manifest");
 let total=0;
 for(let i=0;i<FILES.length;i++){
 const row=m[i];if(!Array.isArray(row)||row.length!==3||row[0]!==FILES[i]||!Number.isSafeInteger(row[1])||row[1]<1||row[1]>MAX_FILE||typeof row[2]!=="string"||!/^[a-f0-9]{64}$/.test(row[2]))deny("invalid runtime manifest entry");
 total+=row[1];if(total>MAX_TOTAL)deny("runtime byte budget exceeded");
 }
 if(manifestDigest(m)!==pin)deny("runtime manifest anchor mismatch");
}
function read(root,name){
 const f=path.join(root,name),fd=fs.openSync(f,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
 const s=fs.fstatSync(fd,{bigint:true});
 if(!s.isFile()||s.nlink!==1n||s.size<1n||s.size>BigInt(MAX_FILE))deny("unsafe runtime file");
 const b=Buffer.alloc(Number(s.size));let pos=0;
 while(pos<b.length){const n=fs.readSync(fd,b,pos,b.length-pos,pos);if(!n)deny("runtime file truncated");pos+=n;}
 const extra=Buffer.alloc(1);if(fs.readSync(fd,extra,0,1,pos)!==0)deny("runtime file grew");
 const a=fs.fstatSync(fd,{bigint:true}),l=fs.lstatSync(f,{bigint:true});
 for(const k of ["dev","ino","size","mtimeNs","ctimeNs"])if(s[k]!==a[k]||s[k]!==l[k])deny("runtime file changed");
 return b;
 }finally{fs.closeSync(fd);}
}
function rootPath(root){if(typeof root!=="string"||!path.isAbsolute(root)||fs.realpathSync.native(root)!==root||!fs.statSync(root).isDirectory())deny("unsafe runtime directory");return root;}
// Candidate only: never substitute this self-measurement for an independent pin.
function measureCandidate(root){rootPath(root);return FILES.map(name=>{const b=read(root,name);return [name,b.length,hash(b)];});}
function withVerifiedRuntime(root,manifest,pin,run){
 rootPath(root);validate(manifest,pin);
 if(typeof run!=="function")deny("invalid runtime callback");
 if(typeof process.getuid!=="function"||typeof fs.constants.O_NOFOLLOW!=="number")deny("unsupported runtime platform");
 const dir=fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()),"palaco-v261-"));
 try{
 fs.chmodSync(dir,0o700);
 const st=fs.lstatSync(dir);
 if(st.uid!==process.getuid()||(st.mode&0o777)!==0o700||!st.isDirectory())deny("unsafe staging directory");
 // Force CommonJS independent of the source tree's package configuration.
 fs.writeFileSync(path.join(dir,"package.json"),'{"type":"commonjs"}',{flag:"wx",mode:0o400});
 for(const [name,size,digest] of manifest){
 const bytes=read(root,name);
 if(bytes.length!==size||hash(bytes)!==digest)deny("runtime file digest mismatch");
 fs.writeFileSync(path.join(dir,name),bytes,{flag:"wx",mode:0o400});
 }
 function check(){
 const expected=[...FILES,"package.json"].sort();
 if(JSON.stringify(fs.readdirSync(dir).sort())!==JSON.stringify(expected))deny("unexpected staged runtime file");
 if(fs.readFileSync(path.join(dir,"package.json"),"utf8")!=='{"type":"commonjs"}')deny("runtime package changed");
 for(const [name,size,digest] of manifest){const b=read(dir,name);if(b.length!==size||hash(b)!==digest)deny("staged runtime changed");}
 }
 check();
 const result=run(path.join(dir,"v261-recovery-archive-audit-worker.js"));
 if(result&&typeof result.then==="function")deny("async runtime unsupported");
 check();return result;
 }finally{fs.rmSync(dir,{recursive:true,force:true});}
}
module.exports={DOMAIN,FILES,manifestDigest,measureCandidate,withVerifiedRuntime};
