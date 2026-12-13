"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const {payload}=require("./v280-parser-recovery-ledger-reopening-attestation");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-recovery-ledger-reopening-challenge-checkpoint/1";
const hash=x=>createHash("sha256").update(x).digest("hex");
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid reopening checkpoint digest");return x;}
function time(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid reopening checkpoint time");return x;}
// Caller owns the transaction. Canonical row order is independent of insertion order.
function inspectTransaction(db){
 const rows=db.prepare("SELECT challenge,expected,first_pin,second_pin,issued_ms,expires_ms,consumed_ms,claim_digest FROM main.parser_reopening_challenges_v280 ORDER BY challenge COLLATE BINARY LIMIT 100001").iterate();
 let digest=hash(JSON.stringify([DOMAIN,"GENESIS"])),count=0,consumed=0,previous="";
 for(const r of rows){
  if(++count>100000)deny("reopening checkpoint row budget exceeded");
  const challenge=hex(r.challenge),a=hex(r.first_pin),b=hex(r.second_pin),issued=time(r.issued_ms),expires=time(r.expires_ms);
  if(challenge<=previous||a===b||expires<=issued||expires-issued>300000)deny("invalid reopening checkpoint row");
  previous=challenge;
  if(typeof r.expected!=="string"||r.expected.length>4096)deny("invalid reopening checkpoint context");
  const context=JSON.parse(r.expected),bytes=payload(context),claim=hash(bytes);
  if(context.reopeningChallenge!==challenge)deny("reopening checkpoint challenge binding mismatch");
  let receipt=null;
  if(r.consumed_ms!==null){
   const at=time(r.consumed_ms),stored=hex(r.claim_digest);
   if(at<issued||at>=expires||stored!==claim)deny("invalid reopening checkpoint consumption");
   receipt=[at,stored];consumed++;
  }else if(r.claim_digest!==null)deny("invalid reopening checkpoint consumption");
  digest=hash(JSON.stringify([DOMAIN,"ROW",digest,challenge,claim,a,b,issued,expires,receipt]));
 }
 const stateDigest=hash(JSON.stringify([DOMAIN,"CHECKPOINT",digest,count,consumed]));
 const policyObject=db.prepare("SELECT type FROM main.sqlite_schema WHERE name='parser_reopening_writer_policy_v280'").get();
 if(!policyObject)return Object.freeze({checkpointDigest:stateDigest,rowsChecked:count,consumedChallenges:consumed});
 if(policyObject.type!=="table")deny("invalid reopening writer policy object");
 const policies=db.prepare("SELECT id,activation_checkpoint FROM main.parser_reopening_writer_policy_v280 LIMIT 2").all();
 if(policies.length===0)return Object.freeze({checkpointDigest:stateDigest,rowsChecked:count,consumedChallenges:consumed});
 if(policies.length!==1||policies[0].id!==1)deny("invalid reopening writer policy singleton");
 const activationCheckpointDigest=hex(policies[0].activation_checkpoint);
 const checkpointDigest=hash(JSON.stringify([DOMAIN,"ACTIVE_WRITER_POLICY/1",stateDigest,activationCheckpointDigest]));
 return Object.freeze({checkpointDigest,rowsChecked:count,consumedChallenges:consumed,persistentAnchoredWriterRequired:true,activationCheckpointDigest});
}
function inspect(path){
 if(typeof path!=="string"||!path||path===":memory:"||path.startsWith("file:"))deny("persistent reopening database required");
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec("PRAGMA busy_timeout=5000; PRAGMA query_only=ON; BEGIN;");
  const result=inspectTransaction(db);
  db.exec("COMMIT");return result;
 }finally{db.close();}
}
// An exact-state comparison, not a proof of independent anchor origin or freshness.
// Stored claim digests do not contain the original signatures; no signature replay audit.
function audit(path,expectedDigest){
 const pin=hex(expectedDigest),v=inspect(path);
 if(v.checkpointDigest!==pin)deny("reopening checkpoint anchor mismatch");
 return Object.freeze({...v,verdict:"ANCHORED_LOCAL_REOPENING_STATE_ONLY",exactCheckpointMatch:true,storedWitnessSignaturesReverified:false,externalAnchorIndependentlyAuthenticated:false,databaseRollbackProtectionVerified:false,reopeningExecutionAllowed:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,inspect,audit,inspectTransaction};
