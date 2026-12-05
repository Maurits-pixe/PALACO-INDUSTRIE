"use strict";
const test=require("node:test");
const assert=require("node:assert/strict");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {generateKeyPairSync,sign}=require("node:crypto");
const {ConcurrencyAssurance,genesis}=require("../security/v192-concurrency-assurance");
const {DOMAIN,payload,verifyCheckpoint,auditWithCheckpoint,recordWithCheckpoint}=
  require("../security/v194-signed-external-checkpoint");
const A="a".repeat(64),Z="0".repeat(64);
function material(){
 const actors=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const keys=actors.map((key,i)=>({id:"reviewer-"+i,
   publicKeyPem:key.publicKey.export({format:"pem",type:"spki"}).toString(),
   validFromEpoch:0,revokedAtEpoch:null}));
 const trust={registryId:"v194-test",keys,floor:{sequence:0,digest:genesis("v194-test")}};
 const checkpoint={domain:DOMAIN,registryId:trust.registryId,sequence:0,
   headDigest:genesis(trust.registryId),epoch:1,signatures:[]};
 function signed(c=checkpoint,indices=[0,1]){
   const cp={...c,signatures:[]};
   const bytes=payload(cp);
   cp.signatures=indices.map(i=>({signerId:keys[i].id,
     signature:sign(null,bytes,actors[i].privateKey).toString("base64")}));
   return cp;
 }
 return {trust,checkpoint,signed,actors,keys};
}
function ready(t){
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),"palaco-v194-"));
 const registry=new ConcurrencyAssurance(path.join(dir,"db.sqlite"),"v194-test");
 registry.bootstrap(genesis("v194-test"));
 t.after(()=>{registry.close();fs.rmSync(dir,{recursive:true,force:true});});
 return registry;
}
test("v194 independently verifies two Ed25519 witnesses",()=>{
 const m=material(),r=verifyCheckpoint(m.signed(),m.trust);
 assert.equal(r.witnesses,2);assert.equal(r.authorization,"DENY");
});
test("v194 signed checkpoint binds the exact registry identity",()=>{
 const m=material(),cp=m.signed({...m.checkpoint,registryId:"wrong"});
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/identity mismatch/);
});
test("v194 prevents signature-domain confusion",()=>{
 const m=material(),cp=m.signed();
 cp.domain="PALACO/other-domain";
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/domain/);
});
test("v194 denies tampered head after signatures",()=>{
 const m=material(),cp=m.signed({...m.checkpoint,sequence:1});cp.headDigest=A;
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/signature mismatch/);
});
test("v194 denies tampered epoch after signatures",()=>{
 const m=material(),cp=m.signed();cp.epoch=2;
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/signature mismatch/);
});
test("v194 requires two distinct valid signers",()=>{
 const m=material(),cp=m.signed();
 cp.signatures[1]=cp.signatures[0];
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/duplicate signer/);
});
test("v194 rejects one witness",()=>{
 const m=material();
 assert.throws(()=>verifyCheckpoint(m.signed(m.checkpoint,[0]),m.trust),/two independent/);
});
test("v194 denies signer revoked at attestation epoch",()=>{
 const m=material(),cp=m.signed();
 m.trust.keys[1].revokedAtEpoch=1;
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/revoked/);
});
test("v194 denies signer before its activation epoch",()=>{
 const m=material(),cp=m.signed();
 m.trust.keys[1].validFromEpoch=2;
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/not-yet-active/);
});
test("v194 rejects duplicate key material under different signer names",()=>{
 const m=material(),cp=m.signed();
 m.trust.keys[2].publicKeyPem=m.trust.keys[1].publicKeyPem;
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/same signer key repeated/);
});
test("v194 denies unknown signer",()=>{
 const m=material(),cp=m.signed();
 cp.signatures[1].signerId="impostor";
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/untrusted checkpoint signer/);
});
test("v194 trusted minimum sequence rejects rollback",()=>{
 const m=material(),cp=m.signed();
 m.trust.floor={sequence:1,digest:A};
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/rollback/);
});
test("v194 trusted floor rejects equivocation at same sequence",()=>{
 const m=material();
 const cp=m.signed({...m.checkpoint,sequence:1,headDigest:Z});
 m.trust.floor={sequence:1,digest:A};
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/rollback/);
});
test("v194 signed external head supports read-only local history audit",t=>{
 const m=material(),db=ready(t);
 const result=auditWithCheckpoint(db,m.signed(),m.trust);
 assert.equal(result.sequence,0);assert.equal(result.authorization,"DENY");
});
test("v194 signed predecessor gates one evidence-only CAS append",t=>{
 const m=material(),db=ready(t);
 const result=recordWithCheckpoint(db,"one",A,m.signed(),m.trust);
 assert.equal(result.sequence,1);assert.equal(result.authorization,"DENY");
 assert.equal(db.audit(result.digest).sequence,1);
 assert.throws(()=>recordWithCheckpoint(db,"two",A,m.signed(),m.trust),/external head mismatch/);
});
test("v194 refuses signed stale head after valid local write",t=>{
 const m=material(),db=ready(t);
 const cp=m.signed();
 db.record("one",A,db.head().digest);
 assert.throws(()=>auditWithCheckpoint(db,cp,m.trust),/external head mismatch/);
});
test("v194 refuses valid signature with false signed sequence",t=>{
 const m=material(),db=ready(t);
 const cp=m.signed({...m.checkpoint,sequence:4});
 assert.throws(()=>auditWithCheckpoint(db,cp,m.trust),/signed sequence/);
});
test("v194 does not permit different local register identity",t=>{
 const m=material(),db=ready(t);
 db.registerId="different";
 assert.throws(()=>auditWithCheckpoint(db,m.signed(),m.trust),/local register identity/);
});
test("v194 rejects noncanonical base64 Ed25519 signature",()=>{
 const m=material(),cp=m.signed();
 cp.signatures[0].signature="!";
 assert.throws(()=>verifyCheckpoint(cp,m.trust),/signature encoding/);
});
test("v194 refuses empty trusted key material and malformed floor",()=>{
 const m=material();
 assert.throws(()=>verifyCheckpoint(m.signed(),{...m.trust,keys:[]}),/trust policy/);
 assert.throws(()=>verifyCheckpoint(m.signed(),{...m.trust,floor:{sequence:0,digest:"invalid"}}),/digest/);
});
