"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const {payload}=require("./v280-parser-execution-attestation");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-execution-challenge-checkpoint/1";
const hash=x=>createHash("sha256").update(x).digest("hex");
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid checkpoint digest");return x;}
function time(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid checkpoint time");return x;}
// A read-only exact-state checkpoint. The expected digest must be retained outside
// the database by a trusted authority. Legitimate updates require a new checkpoint.
function inspect(path){
 if(typeof path!=="string"||!path||path===":memory:"||path.startsWith("file:"))deny("persistent challenge database required");
 const db=new DatabaseSync(path,{readOnly:true});
 try{
 db.exec("PRAGMA busy_timeout=5000; PRAGMA query_only=ON; BEGIN;");
 const result=inspectTransaction(db);
 db.exec("COMMIT");
 return result;
 }finally{db.close();}
}
// Internal trusted connection: caller owns the transaction and its locking policy.
function inspectTransaction(db){
 const rows=db.prepare("SELECT challenge,expected,witness_pin,issued_ms,expires_ms,consumed_ms,attestation_digest FROM parser_execution_challenges_v280 ORDER BY challenge COLLATE BINARY LIMIT 100001").iterate();
 let digest=hash(JSON.stringify([DOMAIN,"GENESIS"])),count=0,consumed=0,previous="";
 for(const r of rows){
  if(++count>100000)deny("checkpoint row budget exceeded");
  const challenge=hex(r.challenge),pin=hex(r.witness_pin),issued=time(r.issued_ms),expires=time(r.expires_ms);
  if(challenge<=previous||expires<=issued||expires-issued>300000)deny("invalid checkpoint row");
  previous=challenge;
  if(typeof r.expected!=="string"||r.expected.length>4096)deny("invalid checkpoint context");
  const context=JSON.parse(r.expected),bytes=payload(context);
  if(context.challenge!==challenge)deny("checkpoint challenge binding mismatch");
  let receipt=null;
  if(r.consumed_ms!==null){
   const at=time(r.consumed_ms),attestation=hex(r.attestation_digest);
   if(at<issued||at>=expires||attestation!==hash(bytes))deny("invalid checkpoint consumption");
   receipt=[at,attestation];consumed++;
  }else if(r.attestation_digest!==null)deny("invalid checkpoint consumption");
  digest=hash(JSON.stringify([DOMAIN,"ROW",digest,challenge,hash(bytes),pin,issued,expires,receipt]));
 }
 const stateDigest=hash(JSON.stringify([DOMAIN,"CHECKPOINT",digest,count,consumed]));
 // Preserve inactive historical digests; active policy uses a distinct envelope.
 const schema=db.prepare("SELECT type FROM sqlite_schema WHERE name='parser_execution_writer_policy_v280'").get();
 if(!schema)return Object.freeze({checkpointDigest:stateDigest,rowsChecked:count,consumedChallenges:consumed});
 if(schema.type!=="table")deny("invalid checkpoint policy schema");
 const policies=db.prepare("SELECT id,activation_checkpoint FROM parser_execution_writer_policy_v280 LIMIT 2").all();
 if(!policies.length)return Object.freeze({checkpointDigest:stateDigest,rowsChecked:count,consumedChallenges:consumed});
 if(policies.length!==1||policies[0].id!==1)deny("invalid checkpoint policy row");
 const activationCheckpointDigest=hex(policies[0].activation_checkpoint);
 const checkpointDigest=hash(JSON.stringify([DOMAIN,"ACTIVE_WRITER_POLICY/1",stateDigest,activationCheckpointDigest]));
 return Object.freeze({checkpointDigest,rowsChecked:count,consumedChallenges:consumed,persistentAnchoredWriterRequired:true,activationCheckpointDigest});
}
function audit(path,expectedDigest){
 const pin=hex(expectedDigest),v=inspect(path);
 if(v.checkpointDigest!==pin)deny("challenge checkpoint anchor mismatch");
 return Object.freeze({...v,verdict:"ANCHORED_LOCAL_CHALLENGE_STATE_ONLY",exactCheckpointMatch:true,externalAnchorIndependentlyAuthenticated:false,databaseRollbackProtectionVerified:false,parserExecutionIndependentlyVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,inspect,audit,inspectTransaction};
