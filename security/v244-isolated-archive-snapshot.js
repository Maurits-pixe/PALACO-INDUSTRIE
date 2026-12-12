"use strict";
const fs=require("node:fs"),path=require("node:path"),os=require("node:os");
const {createHash}=require("node:crypto");
const DOMAIN="PALACO-INDUSTRIE/v244/isolated-archive/1";
function deny(s){throw new Error("DENY: "+s);}
function identity(a,b){return a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mtimeNs===b.mtimeNs&&a.ctimeNs===b.ctimeNs;}
function sidecars(f){for(const s of ["-wal","-shm","-journal"]){try{fs.lstatSync(f+s);deny("archive sidecar present");}catch(e){if(e.code!=="ENOENT")throw e;}}}
function withIsolatedArchive(filename,manifest,audit){
 if(typeof audit!=="function")deny("invalid audit");
 if(typeof filename!=="string"||!path.isAbsolute(filename)||path.normalize(filename)!==filename||fs.realpathSync.native(filename)!==filename)deny("unsafe archive path");
 if(!manifest||!Number.isSafeInteger(manifest.bytes)||manifest.bytes<1||manifest.bytes>128000000||typeof manifest.digest!=="string"||!/^[a-f0-9]{64}$/.test(manifest.digest))deny("invalid archive manifest");
 const bytes=manifest.bytes,expected=manifest.digest;
 if(typeof fs.constants.O_NOFOLLOW!=="number"||typeof process.getuid!=="function")deny("unsupported isolation platform");
 const root=fs.realpathSync.native(os.tmpdir()),dir=fs.mkdtempSync(path.join(root,"palaco-v244-"));
 const target=path.join(dir,"archive.sqlite");
 let source,output;
 try{
 fs.chmodSync(dir,0o700);
 const d=fs.lstatSync(dir);
 if(!d.isDirectory()||d.isSymbolicLink()||d.uid!==process.getuid()||(d.mode&0o777)!==0o700)deny("unsafe isolation directory");
 sidecars(filename);
 source=fs.openSync(filename,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 const before=fs.fstatSync(source,{bigint:true});
 if(!before.isFile()||before.nlink!==1n||before.size!==BigInt(bytes))deny("archive size or identity mismatch");
 output=fs.openSync(target,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
 const hash=createHash("sha256"),buffer=Buffer.alloc(65536);let pos=0;
 while(pos<bytes){
 const n=fs.readSync(source,buffer,0,Math.min(buffer.length,bytes-pos),pos);
 if(n===0)deny("archive truncated");
 hash.update(buffer.subarray(0,n));
 let written=0;while(written<n){const k=fs.writeSync(output,buffer,written,n-written,pos+written);if(k<=0)deny("copy write failed");written+=k;}pos+=n;
 }
 if(fs.readSync(source,buffer,0,1,pos)!==0)deny("archive grew");
 if(!identity(before,fs.fstatSync(source,{bigint:true})))deny("source changed during copy");
 if(!identity(before,fs.lstatSync(filename,{bigint:true})))deny("source replaced during copy");
 sidecars(filename);
 if(hash.digest("hex")!==expected)deny("archive digest mismatch");
 fs.fsyncSync(output);fs.fchmodSync(output,0o400);fs.closeSync(output);output=undefined;
 fs.closeSync(source);source=undefined;
 const snapshot=fs.lstatSync(target,{bigint:true});
 function check(){
 sidecars(target);
 const fd=fs.openSync(target,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
 try{
 const st=fs.fstatSync(fd,{bigint:true});
 if(!st.isFile()||st.nlink!==1n||!identity(snapshot,st)||(st.mode&0o777n)!==0o400n)deny("isolated archive identity changed");
 const h=createHash("sha256");let p=0;
 while(p<bytes){const n=fs.readSync(fd,buffer,0,Math.min(buffer.length,bytes-p),p);if(!n)deny("isolated archive truncated");h.update(buffer.subarray(0,n));p+=n;}
 if(h.digest("hex")!==expected||!identity(st,fs.fstatSync(fd,{bigint:true}))||!identity(st,fs.lstatSync(target,{bigint:true})))deny("isolated archive changed");
 }finally{fs.closeSync(fd);}
 }
 check();
 const result=audit(target);
 if(result&&typeof result.then==="function")deny("asynchronous audit unsupported");
 check();return result;
 }finally{
 try{if(output!==undefined)fs.closeSync(output);}finally{try{if(source!==undefined)fs.closeSync(source);}finally{fs.rmSync(dir,{recursive:true,force:true});}}
 }
}
module.exports={DOMAIN,withIsolatedArchive};
