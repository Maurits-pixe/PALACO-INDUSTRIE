"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {assertSocketPeer}=require("../security/v225-authenticated-socket-peer");
const {checkCertificate,certificatePin}=require("../security/v223-authenticated-custody-transport");
const {pinnedLookup}=require("../security/v224-network-egress-guard");
const {execFileSync}=require("node:child_process");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path"),https=require("node:https");
const peer={encrypted:true,authorized:true,remoteFamily:"IPv4",remoteAddress:"8.8.8.8",getProtocol:()=>"TLSv1.3"};
test("authenticated matching peer accepted",()=>assert.equal(assertSocketPeer(peer,"8.8.8.8"),true));
for(const [name,changes] of [["different address",{remoteAddress:"1.1.1.1"}],["private address",{remoteAddress:"127.0.0.1"}],["unauthorized TLS",{authorized:false}],["plaintext",{encrypted:false}],["IPv6",{remoteFamily:"IPv6"}],["old TLS",{getProtocol:()=>"TLSv1.1"}]])test(name+" denied",()=>assert.throws(()=>assertSocketPeer({...peer,...changes},"8.8.8.8"),/DENY/));
test("private expected address denied even when matching",()=>assert.throws(()=>assertSocketPeer({...peer,remoteAddress:"127.0.0.1"},"127.0.0.1"),/DENY/));
test("TLS 1.2 accepted",()=>assert.equal(assertSocketPeer({...peer,getProtocol:()=>"TLSv1.2"},"8.8.8.8"),true));
test("repeated lookup cannot change pinned address",()=>{const lookup=pinnedLookup("custody.example","8.8.8.8");for(let i=0;i<3;i++)lookup("custody.example",{family:4},(e,a)=>{assert.ifError(e);assert.equal(a,"8.8.8.8");});});
test("real TLS loopback fixture validates CA, hostname and SPKI; production guard rejects loopback", {timeout:15000},async t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"v225-"));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const key=path.join(dir,"key.pem"),cert=path.join(dir,"cert.pem");
 execFileSync("openssl",["req","-x509","-newkey","rsa:2048","-nodes","-days","1","-subj","/CN=custody.example","-addext","subjectAltName=DNS:custody.example","-keyout",key,"-out",cert],{stdio:"ignore"});
 const pem=fs.readFileSync(cert),pin=certificatePin(pem);
 const server=https.createServer({key:fs.readFileSync(key),cert:pem},(req,res)=>{res.end("fixture");});
 await new Promise((resolve,reject)=>{server.once("error",reject);server.listen(0,"127.0.0.1",resolve);});
 t.after(()=>new Promise(resolve=>server.close(resolve)));
 function request(expectedPin,host="custody.example",ca=pem){
 return new Promise((resolve,reject)=>{
 const req=https.get({hostname:"127.0.0.1",port:server.address().port,servername:host,ca,agent:false,rejectUnauthorized:true,checkServerIdentity:(name,c)=>checkCertificate(name,c,expectedPin)},res=>{
 try{assert.equal(res.socket.authorized,true);assert.throws(()=>assertSocketPeer(res.socket,"127.0.0.1"),/DENY/);}catch(e){reject(e);}
 let data="";res.on("data",b=>data+=b);res.on("end",()=>resolve(data));res.on("error",reject);
 });req.on("error",reject);req.setTimeout(3000,()=>req.destroy(new Error("timeout")));
 });
 }
 assert.equal(await request(pin),"fixture");
 await assert.rejects(request("0".repeat(64)),/SPKI pin mismatch/);
 await assert.rejects(request(pin,"other.example"),/hostname|altname/i);
 await assert.rejects(request(pin,"custody.example",[]),/self.signed|certificate/i);
});
