"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign,createHash,X509Certificate}=require("node:crypto");
const {execFileSync}=require("node:child_process");
const {mkdtempSync,readFileSync,rmSync}=require("node:fs");
const {tmpdir}=require("node:os");
const path=require("node:path"),https=require("node:https");
const {DOMAIN:RECEIPT_DOMAIN,receiptBytes,verifyReceipt}=require("../security/v209-witness-publication");
const {endpoint,requestBytes,peerPin,transport,publishHead}=
 require("../security/v210-https-witness-transport");
let index=0;
function fixture(){
 const keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"W"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const head={registerId:"v201-test",sequence:2,digest:"a".repeat(64)};
 const config={url:"https://witness.example/v1/witness/publish",witnessId:"W0",
  caPem:"-----BEGIN CERTIFICATE-----\ntest\n-----END CERTIFICATE-----",
  spkiSha256:"b".repeat(64)};
 const receipt=(w=0,overrides={})=>{
  const r={domain:RECEIPT_DOMAIN,registerId:head.registerId,witnessId:"W"+w,
   sequence:head.sequence,digest:head.digest,publicationId:"p"+(++index),...overrides};
  return {receipt:r,signature:sign(null,receiptBytes(r),keys[w].privateKey).toString("base64")};
 };
 const registry={stored:[],state:()=>({status:"HOLD"}),receive(p,t){
  verifyReceipt(p,t);this.stored.push(p);
  return {verdict:"WITNESS_RECEIPT_RECORDED_ONLY",authorization:"DENY"};
 }};
 const send=(packet)=>async(_config,body)=>{
  assert.deepEqual(JSON.parse(body.toString()),[
   "PALACO-INDUSTRIE/v210/https-witness-transport/1","PUBLISH",
   head.registerId,head.sequence,head.digest,packet.receipt.publicationId]);
  return JSON.stringify(packet);
 };
 return {trust,head,config,registry,receipt,send};
}
test("v210 accepts a matching independently signed response and persists it",async()=>{
 const x=fixture(),p=x.receipt();
 const r=await publishHead(x.config,x.head,p.receipt.publicationId,x.trust,x.registry,x.send(p));
 assert.equal(r.witnessId,"W0");assert.equal(r.authorization,"DENY");
 assert.equal(x.registry.stored.length,1);
});
test("v210 rejects changed witness identity even if a different witness signs it",async()=>{
 const x=fixture(),p=x.receipt(1);
 await assert.rejects(publishHead(x.config,x.head,p.receipt.publicationId,x.trust,x.registry,x.send(p)),
  /signed witness receipt\/request mismatch/);
 assert.equal(x.registry.stored.length,0);
});
test("v210 rejects a signed response to the wrong publication ID",async()=>{
 const x=fixture(),p=x.receipt();
 await assert.rejects(publishHead(x.config,x.head,"different",x.trust,x.registry,async()=>JSON.stringify(p)),
  /signed witness receipt\/request mismatch/);
});
test("v210 rejects an old or divergent head even if signature is valid",async()=>{
 const x=fixture(),p=x.receipt(0,{digest:"c".repeat(64)});
 await assert.rejects(publishHead(x.config,x.head,p.receipt.publicationId,x.trust,x.registry,
   async()=>JSON.stringify(p)),/signed witness receipt\/request mismatch/);
});
test("v210 rejects forged response signature without modifying registry",async()=>{
 const x=fixture(),p=x.receipt();p.signature=x.receipt(1).signature;
 await assert.rejects(publishHead(x.config,x.head,p.receipt.publicationId,x.trust,x.registry,
   async()=>JSON.stringify(p)),/publication signature mismatch/);
 assert.equal(x.registry.stored.length,0);
});
test("v210 refuses malformed JSON and oversized responses",async()=>{
 const x=fixture();
 await assert.rejects(publishHead(x.config,x.head,"x",x.trust,x.registry,async()=>"{"),
  /invalid witness JSON response/);
 await assert.rejects(publishHead(x.config,x.head,"x",x.trust,x.registry,async()=>"x".repeat(65537)),
  /untrusted witness response size/);
});
test("v210 rejects insecure or credential-bearing witness endpoints",()=>{
 const x=fixture();
 for(const url of ["http://witness.example/v1/witness/publish",
  "https://u:pass@witness.example/v1/witness/publish",
  "https://witness.example/v1/witness/publish?token=123",
  "https://witness.example/other","https://witness.example/v1/witness/publish#fragment"])
  assert.throws(()=>endpoint({...x.config,url}),/untrusted witness HTTPS endpoint/);
});
test("v210 rejects absent TLS trust anchor and malformed SPKI pins",()=>{
 const x=fixture();
 assert.throws(()=>endpoint({...x.config,caPem:""}),/invalid pinned HTTPS witness configuration/);
 assert.throws(()=>endpoint({...x.config,spkiSha256:"a"}),/invalid SHA-256 pin/);
});
test("v210 quarantined v209 registry refuses transport before request",async()=>{
 const x=fixture();x.registry.state=()=>({status:"QUARANTINED"});
 let called=false;
 await assert.rejects(publishHead(x.config,x.head,"x",x.trust,x.registry,
  async()=>{called=true;return "";}),/split-view quarantine persists/);
 assert.equal(called,false);
});
test("v210 normalizes canonical archive request and refuses malformed state",()=>{
 const x=fixture();
 assert.equal(requestBytes(x.head,"x").length>0,true);
 assert.throws(()=>requestBytes({...x.head,sequence:-1},"x"),/invalid archive checkpoint/);
 assert.throws(()=>requestBytes(x.head,"?"),/invalid identity/);
});
test("v210 real local HTTPS TLS identity and SPKI pin accepts signed receipt",async t=>{
 const x=fixture(),dir=mkdtempSync(path.join(tmpdir(),"palaco-v210-"));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const cert=path.join(dir,"cert.pem"),key=path.join(dir,"key.pem");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes",
   "-keyout",key,"-out",cert,"-days","1","-subj","/CN=localhost",
   "-addext","subjectAltName=DNS:localhost"]);
 const pem=readFileSync(cert,"utf8");
 const pin=createHash("sha256").update(new X509Certificate(pem).publicKey.export({
   format:"der",type:"spki"})).digest("hex");
 const p=x.receipt();
 const server=https.createServer({cert:pem,key:readFileSync(key)},(req,res)=>{
  assert.equal(req.method,"POST");
  assert.equal(req.url,"/v1/witness/publish");
  req.resume();
  res.writeHead(200,{"content-type":"application/json"});
  res.end(JSON.stringify(p));
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 const port=server.address().port;
 const config={...x.config,url:`https://localhost:${port}/v1/witness/publish`,
  caPem:pem,spkiSha256:pin};
 const outcome=await publishHead(config,x.head,p.receipt.publicationId,x.trust,x.registry);
 assert.equal(outcome.verdict,"WITNESS_RECEIPT_RECORDED_ONLY");
 assert.equal(x.registry.stored.length,1);
});
test("v210 real HTTPS rejects wrong SPKI pin with valid trusted TLS cert",async t=>{
 const x=fixture(),dir=mkdtempSync(path.join(tmpdir(),"palaco-v210-"));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const cert=path.join(dir,"cert.pem"),key=path.join(dir,"key.pem");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes",
   "-keyout",key,"-out",cert,"-days","1","-subj","/CN=localhost",
   "-addext","subjectAltName=DNS:localhost"]);
 const pem=readFileSync(cert,"utf8");
 const server=https.createServer({cert:pem,key:readFileSync(key)},(req,res)=>{
  req.resume();res.writeHead(200,{"content-type":"application/json"});res.end("{}");
 });
 t.after(()=>server.close());
 await new Promise(resolve=>server.listen(0,"localhost",resolve));
 await assert.rejects(transport({...x.config,
   url:`https://localhost:${server.address().port}/v1/witness/publish`,
   caPem:pem,spkiSha256:"0".repeat(64)},Buffer.from("{}")),
  /TLS SPKI pin mismatch/);
});
