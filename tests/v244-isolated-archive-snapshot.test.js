"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {createHash}=require("node:crypto");
const {withIsolatedArchive}=require("../security/v244-isolated-archive-snapshot");
function fixture(t){
 const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),"v244-test-")));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,"source.sqlite"),bytes=Buffer.from("authenticated test bytes");
 fs.writeFileSync(file,bytes);
 const manifest={bytes:bytes.length,digest:createHash("sha256").update(bytes).digest("hex")};
 return {file,bytes,manifest};
}
test("private read-only copy and cleanup after success",t=>{const x=fixture(t);let copy;const result=withIsolatedArchive(x.file,x.manifest,f=>{copy=f;assert.notEqual(f,x.file);assert.deepEqual(fs.readFileSync(f),x.bytes);assert.equal(fs.statSync(f).mode&0o777,0o400);assert.equal(fs.statSync(path.dirname(f)).mode&0o777,0o700);return 42;});assert.equal(result,42);assert.equal(fs.existsSync(path.dirname(copy)),false);});
test("source replacement during audit cannot affect authenticated copy",t=>{const x=fixture(t);withIsolatedArchive(x.file,x.manifest,f=>{fs.renameSync(x.file,x.file+".old");fs.writeFileSync(x.file,"replacement");assert.deepEqual(fs.readFileSync(f),x.bytes);});});
test("source symlink denied",t=>{const x=fixture(t);fs.symlinkSync(x.file,x.file+".link");assert.throws(()=>withIsolatedArchive(x.file+".link",x.manifest,()=>{}),/unsafe archive path/);});
test("source hardlink denied",t=>{const x=fixture(t);fs.linkSync(x.file,x.file+".hard");assert.throws(()=>withIsolatedArchive(x.file,x.manifest,()=>{}),/archive size or identity mismatch/);});
test("dangling source sidecar denied",t=>{const x=fixture(t);fs.symlinkSync(x.file+".missing",x.file+"-wal");assert.throws(()=>withIsolatedArchive(x.file,x.manifest,()=>{}),/archive sidecar present/);});
test("wrong digest rejected before callback",t=>{const x=fixture(t);let called=false;assert.throws(()=>withIsolatedArchive(x.file,{...x.manifest,digest:"0".repeat(64)},()=>{called=true;}),/archive digest mismatch/);assert.equal(called,false);});
test("snapshot replacement rejected even with identical bytes",t=>{const x=fixture(t);assert.throws(()=>withIsolatedArchive(x.file,x.manifest,f=>{fs.renameSync(f,f+".old");fs.writeFileSync(f,x.bytes,{mode:0o400});}),/isolated archive identity changed/);});
test("snapshot mutation rejected",t=>{const x=fixture(t);assert.throws(()=>withIsolatedArchive(x.file,x.manifest,f=>{fs.chmodSync(f,0o600);fs.writeFileSync(f,Buffer.alloc(x.bytes.length));fs.chmodSync(f,0o400);}),/isolated archive identity changed/);});
test("snapshot sidecar rejected",t=>{const x=fixture(t);assert.throws(()=>withIsolatedArchive(x.file,x.manifest,f=>fs.writeFileSync(f+"-journal","unexpected")),/archive sidecar present/);});
test("cleanup after callback failure",t=>{const x=fixture(t);let copy;assert.throws(()=>withIsolatedArchive(x.file,x.manifest,f=>{copy=f;throw Error("synthetic audit failure");}),/synthetic audit failure/);assert.equal(fs.existsSync(path.dirname(copy)),false);});
test("async callback rejected",t=>{const x=fixture(t);assert.throws(()=>withIsolatedArchive(x.file,x.manifest,()=>Promise.resolve(1)),/asynchronous audit unsupported/);});
test("oversized manifest rejected",t=>{const x=fixture(t);assert.throws(()=>withIsolatedArchive(x.file,{...x.manifest,bytes:128000001},()=>{}),/invalid archive manifest/);});
