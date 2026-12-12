"use strict";
const {DatabaseSync}=require("node:sqlite");
const {randomBytes}=require("node:crypto");
const {statSync}=require("node:fs");
const {audit:verifyClaim}=require("./v280-parser-execution-attestation");
const {inspectTransaction}=require("./v280-parser-execution-challenge-checkpoint");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-execution-challenge-registry/1";
const FIELDS=Object.freeze(["parserDigest","configurationDigest","manifestDigest","adapterEvidenceDigest","convergenceDigest","environmentDigest"]);
const now=Date.now.bind(Date);
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid challenge registry digest");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid challenge registry record");
 const out={};
 for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d))deny("invalid challenge registry record");out[k]=hex(d.value);}
 return Object.freeze(out);
}
// Host-controlled local database path, clock and witness pin are trust prerequisites.
// Database rollback, deletion and replacement are outside this local replay boundary.
function openInternal(path,strict,reopenPin=null){
 if(typeof path!=="string"||!path||path===":memory:"||path.startsWith("file:"))deny("persistent challenge database required");
 if(reopenPin!==null){let st;try{st=statSync(path);}catch{deny("existing anchored registry required");}if(!st.isFile())deny("existing anchored registry required");}
 const db=new DatabaseSync(path);
 try{
 db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
 // Exact schema allowlist for the two protected tables. Reject unexpected indexes/triggers too.
 const expectedSchema=Object.freeze(["CREATE TABLE parser_execution_challenges_v280(challenge TEXT PRIMARY KEY, expected TEXT NOT NULL, witness_pin TEXT NOT NULL, issued_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, consumed_ms INTEGER, attestation_digest TEXT, CHECK(expires_ms>issued_ms), CHECK((consumed_ms IS NULL)=(attestation_digest IS NULL))) STRICT","CREATE TABLE parser_execution_writer_policy_v280(id INTEGER PRIMARY KEY CHECK(id=1), activation_checkpoint TEXT NOT NULL CHECK(length(activation_checkpoint)=64)) STRICT","CREATE TRIGGER parser_execution_writer_policy_no_update_v280 BEFORE UPDATE ON parser_execution_writer_policy_v280 BEGIN SELECT RAISE(ABORT,'DENY: immutable writer policy'); END","CREATE TRIGGER parser_execution_writer_policy_no_delete_v280 BEFORE DELETE ON parser_execution_writer_policy_v280 BEGIN SELECT RAISE(ABORT,'DENY: immutable writer policy'); END"]);
 function verifySchema(){
  const rows=db.prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_schema WHERE tbl_name IN ('parser_execution_challenges_v280','parser_execution_writer_policy_v280') ORDER BY name").all();
  const actual=rows.filter(r=>r.sql!==null).map(r=>r.sql).sort();
  const auto=rows.filter(r=>r.sql===null);
  if(actual.length!==expectedSchema.length||actual.some((v,i)=>v!==[...expectedSchema].sort()[i])||auto.length!==1||auto[0].type!=="index"||auto[0].name!=="sqlite_autoindex_parser_execution_challenges_v280_1")deny("protected writer schema mismatch");
 }
 // Bootstrap only a database without protected objects; never repair a partial schema.
 db.exec("BEGIN IMMEDIATE");
 try{
  const existing=db.prepare("SELECT name FROM main.sqlite_schema WHERE tbl_name IN ('parser_execution_challenges_v280','parser_execution_writer_policy_v280') OR name IN ('parser_execution_challenges_v280','parser_execution_writer_policy_v280','parser_execution_writer_policy_no_update_v280','parser_execution_writer_policy_no_delete_v280') LIMIT 1").get();
  if(!existing){if(reopenPin!==null)deny("existing anchored schema required");for(const sql of expectedSchema)db.exec(sql);}
  verifySchema();
  if(reopenPin!==null){const state=inspectTransaction(db);if(state.checkpointDigest!==reopenPin)deny("reopen checkpoint anchor mismatch");if(state.persistentAnchoredWriterRequired!==true)deny("active persistent writer policy required");}
  db.exec("COMMIT");
 }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 const policy=db.prepare("SELECT activation_checkpoint FROM parser_execution_writer_policy_v280 WHERE id=1");
 const activatePolicy=db.prepare("INSERT INTO parser_execution_writer_policy_v280(id,activation_checkpoint) VALUES(1,?)");
 // Recheck within every write transaction, including handles opened before activation.
 function enforcePolicy(checkpointPin){verifySchema();const p=policy.get();if(p){hex(p.activation_checkpoint);if(checkpointPin===null)deny("persistent anchored writer required");}}
 const insert=db.prepare("INSERT INTO parser_execution_challenges_v280(challenge,expected,witness_pin,issued_ms,expires_ms) VALUES(?,?,?,?,?)");
 const select=db.prepare("SELECT expected,witness_pin,issued_ms,expires_ms,consumed_ms FROM parser_execution_challenges_v280 WHERE challenge=?");
 const consumeRow=db.prepare("UPDATE parser_execution_challenges_v280 SET consumed_ms=?,attestation_digest=? WHERE challenge=? AND consumed_ms IS NULL AND issued_ms<=? AND expires_ms>?");
 let closed=false;
 function active(){if(closed)deny("challenge registry closed");}
 function issueInternal(context,witnessPin,ttlMs,checkpointPin){
  active();const c=snapshot(context,FIELDS),pin=hex(witnessPin);
  if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>300000)deny("invalid challenge lifetime");
  db.exec("BEGIN IMMEDIATE");
  try{
   const before=checkpointPin===null?null:inspectTransaction(db);
   if(before!==null&&before.checkpointDigest!==checkpointPin)deny("transaction checkpoint anchor mismatch");
   enforcePolicy(checkpointPin);
   const issued=now(),challenge=randomBytes(32).toString("hex"),expected=Object.freeze({...c,challenge});
   if(insert.run(challenge,JSON.stringify(expected),pin,issued,issued+ttlMs).changes!==1)deny("challenge issuance conflict");
   const after=before===null?null:inspectTransaction(db);
   if(after!==null&&(after.rowsChecked!==before.rowsChecked+1||after.consumedChallenges!==before.consumedChallenges))deny("transaction checkpoint transition mismatch");
   db.exec("COMMIT");
   return Object.freeze({expected,issuedMs:issued,expiresMs:issued+ttlMs,...(before===null?{}:{previousCheckpointDigest:before.checkpointDigest,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false})});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 function issue(context,witnessPin,ttlMs=60000){if(strict)deny("anchored writer required");return issueInternal(context,witnessPin,ttlMs,null);}
 function issueAnchored(context,witnessPin,expectedCheckpointDigest,ttlMs=60000){return issueInternal(context,witnessPin,ttlMs,hex(expectedCheckpointDigest));
 }
 function consumeInternal(record,publicKeyPem,signature,checkpointPin){
  active();const r=snapshot(record,[...FIELDS,"challenge"]);
  db.exec("BEGIN IMMEDIATE");
  try{
   const before=checkpointPin===null?null:inspectTransaction(db);
   if(before!==null&&before.checkpointDigest!==checkpointPin)deny("transaction checkpoint anchor mismatch");
   enforcePolicy(checkpointPin);
   const row=select.get(r.challenge),start=now();
   if(!row)deny("unknown execution challenge");
   if(row.consumed_ms!==null)deny("execution challenge already consumed");
   if(start<row.issued_ms||start>=row.expires_ms)deny("execution challenge outside validity window");
   const expected=snapshot(JSON.parse(row.expected),[...FIELDS,"challenge"]);
   if(expected.challenge!==r.challenge)deny("challenge registry binding mismatch");
   const result=verifyClaim(expected,r,publicKeyPem,row.witness_pin,signature),end=now();
   if(end<start||end>=row.expires_ms)deny("execution challenge outside validity window");
   if(consumeRow.run(end,result.attestationDigest,r.challenge,end,end).changes!==1)deny("execution challenge consumption conflict");
   const after=before===null?null:inspectTransaction(db);
   if(after!==null&&(after.rowsChecked!==before.rowsChecked||after.consumedChallenges!==before.consumedChallenges+1))deny("transaction checkpoint transition mismatch");
   db.exec("COMMIT");
   return Object.freeze({...result,...(before===null?{}:{previousCheckpointDigest:before.checkpointDigest,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true}),verdict:"LOCALLY_CONSUMED_SIGNED_EXECUTION_CLAIM_ONLY",localChallengeConsumptionVerified:true,localChallengeWindowVerified:true,databaseRollbackProtectionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 function consume(record,publicKeyPem,signature){if(strict)deny("anchored writer required");return consumeInternal(record,publicKeyPem,signature,null);}
 // The pin must be independently retained and current; this API cannot authenticate its origin.
 function consumeAnchored(record,publicKeyPem,signature,expectedCheckpointDigest){return consumeInternal(record,publicKeyPem,signature,hex(expectedCheckpointDigest));}
 // Administrative activation is separate from execution authorization.
 function activateAnchoredPolicy(expectedCheckpointDigest){
  active();const pin=hex(expectedCheckpointDigest);
  db.exec("BEGIN IMMEDIATE");
  try{
   verifySchema();
   if(policy.get())deny("persistent writer policy already active");
   const before=inspectTransaction(db);
   if(before.checkpointDigest!==pin)deny("transaction checkpoint anchor mismatch");
   if(activatePolicy.run(pin).changes!==1)deny("writer policy activation conflict");
   const after=inspectTransaction(db);
   if(after.persistentAnchoredWriterRequired!==true||after.activationCheckpointDigest!==pin||after.checkpointDigest===pin||after.rowsChecked!==before.rowsChecked||after.consumedChallenges!==before.consumedChallenges)deny("writer policy checkpoint transition mismatch");
   db.exec("COMMIT");
   return Object.freeze({persistentAnchoredWriterRequired:true,activationCheckpointDigest:pin,previousCheckpointDigest:pin,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 function close(){if(!closed){db.close();closed=true;}}
 return Object.freeze({issue,issueAnchored,consume,consumeAnchored,activateAnchoredPolicy,close});
 }catch(e){db.close();throw e;}
}
// Strict mode is scoped to this handle, not a database-wide access-control boundary.
function open(path){return openInternal(path,false);}
function openStrict(path){return openInternal(path,true);}
// Recovery entry point: trusted host retains current active-policy checkpoint externally.
// This does not independently authenticate the pin or protect the host-controlled path.
function reopenAnchored(path,expectedCheckpointDigest){return openInternal(path,true,hex(expectedCheckpointDigest));}
module.exports={DOMAIN,open,openStrict,reopenAnchored};
