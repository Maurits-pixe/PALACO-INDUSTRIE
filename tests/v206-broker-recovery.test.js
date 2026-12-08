"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const {generateKeyPairSync,sign}=require("node:crypto");
const {buildV203}=require("./fixtures/v203-context.cjs");
const {installWriterBoundary}=require("../security/v203-sqlite-writer-boundary");
const {fingerprint,readDefinitions}=require("../security/v204-pinned-writer-facade");
const {DOMAIN:REQUEST_DOMAIN,requestBytes}=require("../security/v205-signed-ipc-broker");
const {RecoveryBroker,verifyResponse,recoveryBytes}=require("../security/v206-broker-recovery");
let counter=0;
function build(t){
 const q=buildV203();t.after(()=>q.close());
 installWriterBoundary(q.gate,q.history,q.trust,q.pin);
 const caller=generateKeyPairSync("ed25519"),broker=generateKeyPairSync("ed25519");
 const config={dbFile:q.context.dbFile,registerId:"v201-test",
  trustedTriggerPin:fingerprint(readDefinitions(q.gate)),
  callerPublicKeyPem:caller.publicKey.export({format:"pem",type:"spki"}).toString(),
  brokerPrivateKeyPem:broker.privateKey.export({format:"pem",type:"pkcs8"}).toString()};
 const brokerPublicKeyPem=broker.publicKey.export({format:"pem",type:"spki"}).toString();
 const instance=new RecoveryBroker(config);t.after(()=>instance.close());
 const packet=(operation="inspect",args)=>{
  const body={history:q.history,trust:q.trust,pin:q.pin};
  if(args!==undefined)body.args=args;
  const request={domain:REQUEST_DOMAIN,requestId:"v206-"+(++counter),operation,body};
  return {request,signature:sign(null,requestBytes(request),caller.privateKey).toString("base64")};
 };
 const query=(requestId,challenge="recovery-1")=>sign(null,
  recoveryBytes(requestId,challenge),caller.privateKey).toString("base64");
 return {q,config,instance,packet,query,brokerPublicKeyPem};
}
function verified(x,envelope,requestId,challenge){
 return verifyResponse(envelope,{requestId,challenge,
  requestHash:envelope.response.requestHash},x.brokerPublicKeyPem);
}
test("v206 signs independently verifiable CONFIRMED inspection",t=>{
 const x=build(t),p=x.packet();
 const result=x.instance.execute(p,"first-challenge");
 assert.equal(verified(x,result,p.request.requestId,"first-challenge").status,"CONFIRMED");
 assert.equal(result.response.authorization,"DENY");
});
test("v206 signed outcome is bound to the exact caller challenge",t=>{
 const x=build(t),p=x.packet(),r=x.instance.execute(p,"challenge-A");
 assert.throws(()=>verifyResponse(r,{requestId:p.request.requestId,challenge:"challenge-B",
  requestHash:r.response.requestHash},x.brokerPublicKeyPem),/binding mismatch/);
});
test("v206 broker response signature detects modified status",t=>{
 const x=build(t),p=x.packet(),r=x.instance.execute(p,"challenge-A");
 r.response.status="DENIED";
 assert.throws(()=>verified(x,r,p.request.requestId,"challenge-A"),/authentication failed/);
});
test("v206 broker response signature rejects unrelated broker key",t=>{
 const x=build(t),p=x.packet(),r=x.instance.execute(p,"challenge-A");
 const other=generateKeyPairSync("ed25519");
 assert.throws(()=>verifyResponse(r,{requestId:p.request.requestId,
  challenge:"challenge-A",requestHash:r.response.requestHash},
  other.publicKey.export({format:"pem",type:"spki"}).toString()),/authentication failed/);
});
test("v206 durable request replay is denied before underlying broker",t=>{
 const x=build(t),p=x.packet();
 x.instance.execute(p,"first-challenge");
 assert.throws(()=>x.instance.execute(p,"second-challenge"),/durable broker request replay/);
});
test("v206 recovery query must be signed by configured caller",t=>{
 const x=build(t),p=x.packet();
 x.instance.execute(p,"start");
 const attacker=generateKeyPairSync("ed25519");
 const sig=sign(null,recoveryBytes(p.request.requestId,"recover"),attacker.privateKey).toString("base64");
 assert.throws(()=>x.instance.recover(p.request.requestId,"recover",sig),
  /unauthenticated recovery request/);
});
test("v206 authorized recovery returns independently signed final outcome",t=>{
 const x=build(t),p=x.packet();
 x.instance.execute(p,"initial");
 const response=x.instance.recover(p.request.requestId,"recover",x.query(p.request.requestId,"recover"));
 assert.equal(verified(x,response,p.request.requestId,"recover").status,"CONFIRMED");
});
test("v206 staged interruption is INDETERMINATE and never automatically retried",t=>{
 const x=build(t),p=x.packet("consume",x.q.args);
 x.instance.stage(p);
 const recovery=x.instance.recover(p.request.requestId,"recover",x.query(p.request.requestId,"recover"));
 assert.equal(verified(x,recovery,p.request.requestId,"recover").status,"INDETERMINATE");
 assert.equal(recovery.response.detail,"NO_SAFE_RETRY");
 assert.throws(()=>x.instance.execute(p,"again"),/durable broker request replay/);
 assert.equal(x.q.db.db.prepare("SELECT state FROM v200_challenges").get().state,"PENDING");
});
test("v206 signed failure becomes final DENIED and cannot be re-executed",t=>{
 const x=build(t),args=[...x.q.args];
 args[1]={...args[1],signature:"!"};
 const p=x.packet("consume",args),r=x.instance.execute(p,"first");
 assert.equal(verified(x,r,p.request.requestId,"first").status,"DENIED");
 assert.throws(()=>x.instance.execute(p,"again"),/durable broker request replay/);
});
test("v206 successful guarded consumption signs CONFIRMED but stays in v202 quarantine",t=>{
 const x=build(t),p=x.packet("consume",x.q.args);
 const r=x.instance.execute(p,"consume-challenge");
 assert.equal(verified(x,r,p.request.requestId,"consume-challenge").status,"CONFIRMED");
 assert.equal(x.q.gate.state().status,"PENDING");
 assert.equal(x.q.db.db.prepare("SELECT state FROM v200_challenges").get().state,"CONSUMED");
});
test("v206 recovery status persists across new broker instance",t=>{
 const x=build(t),p=x.packet();
 x.instance.execute(p,"before-restart");
 const second=new RecoveryBroker(x.config);
 try{
  const res=second.recover(p.request.requestId,"after-restart",x.query(p.request.requestId,"after-restart"));
  assert.equal(verified(x,res,p.request.requestId,"after-restart").status,"CONFIRMED");
 }finally{second.close();}
});
test("v206 incomplete record remains INDETERMINATE across new broker instance",t=>{
 const x=build(t),p=x.packet();
 x.instance.stage(p);
 const second=new RecoveryBroker(x.config);
 try{
  const res=second.recover(p.request.requestId,"after-restart",x.query(p.request.requestId,"after-restart"));
  assert.equal(verified(x,res,p.request.requestId,"after-restart").status,"INDETERMINATE");
 }finally{second.close();}
});
test("v206 rejects unsigned recovery requests and nonexistent IDs",t=>{
 const x=build(t),p=x.packet();
 x.instance.execute(p,"first");
 assert.throws(()=>x.instance.recover(p.request.requestId,"look","!"),/signature encoding/);
 assert.throws(()=>x.instance.recover("unknown-id","look",x.query("unknown-id","look")),
  /unknown recovery request/);
});
test("v206 rejects tampered request before staging a recovery record",t=>{
 const x=build(t),p=x.packet();
 p.request.body.pin={...x.q.pin,registerId:"malicious"};
 assert.throws(()=>x.instance.execute(p,"attempt"),/IPC authentication failed/);
 assert.equal(x.q.db.db.prepare("SELECT count(*) AS n FROM v206_recovery").get().n,0);
});
