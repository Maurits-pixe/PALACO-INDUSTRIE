"use strict";
// Synthetic signed v201 baseline over real isolated v200/v202 SQLite state.
const {generateKeyPairSync,sign}=require("node:crypto");
const {build}=require("./v201-context.cjs");
const {DOMAIN:SNAP,genesis,attestationBytes,linkedDigest}=
 require("../../security/v201-nonce-snapshot-succession");
const {MandatorySnapshotGate}=require("../../security/v202-mandatory-snapshot-gate");
function buildV203(){
 const x=build(),keys=Array.from({length:3},()=>generateKeyPairSync("ed25519"));
 const trust={witnesses:keys.map((k,i)=>({id:"WIT"+i,
  publicKeyPem:k.publicKey.export({format:"pem",type:"spki"}).toString()}))};
 const registerId="v201-test",history={domain:SNAP,registerId,entries:[]};
 const pin={registerId,genesisDigest:genesis(registerId),
  latest:{sequence:0,digest:genesis(registerId)}};
 function add(snapshot,eventId,signers=[0,1]){
  const e={domain:SNAP,registerId,sequence:history.entries.length+1,
   previous:pin.latest.digest,snapshot,eventId,signatures:[]};
  const bytes=attestationBytes(e);
  e.signatures=signers.map(i=>({witnessId:"WIT"+i,
    signature:sign(null,bytes,keys[i].privateKey).toString("base64")}));
  history.entries.push(e);pin.latest={sequence:history.entries.length,digest:linkedDigest(e)};
  return e;
 }
 add(x.db.snapshot(),"BASELINE");
 const gate=new MandatorySnapshotGate(x.db,registerId);
 gate.initialize(history,trust,pin);
 const args=[x.context.proof,x.context.receipt,x.context.pem,x.context.trust,x.context.expected];
 return {...x,keys,trust,history,pin,add,gate,args};
}
module.exports={buildV203};
