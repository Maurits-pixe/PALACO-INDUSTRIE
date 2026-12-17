"use strict";
const {DatabaseSync}=require("node:sqlite");
const {randomBytes}=require("node:crypto");
const {statSync}=require("node:fs");
const {audit:verifyReopening}=require("./v280-parser-recovery-ledger-reopening-attestation");
const {inspectTransaction}=require("./v280-parser-recovery-ledger-reopening-challenge-checkpoint");
const DOMAIN="PALACO-INDUSTRIE/v280/parser-recovery-ledger-reopening-challenge-registry/1";
const FIELDS=Object.freeze(["registryDigest","checkpointDigest","historyHeadDigest"]);
const now=Date.now.bind(Date);
function deny(s){throw Error("DENY: "+s);}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid reopening registry digest");return x;}
function snapshot(x,fields){
 if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length)deny("invalid reopening registry record");
 const out={};for(const k of fields){const d=Object.getOwnPropertyDescriptor(x,k);if(!d||!d.enumerable||!("value" in d))deny("invalid reopening registry record");out[k]=hex(d.value);}return Object.freeze(out);
}
// Separate host-controlled local ledger. No independent authority, clock, path,
// database rollback protection or actual reopening permission is established here.
function openInternal(path,strict,reopenPin=null){
 if(typeof path!=="string"||!path||path===":memory:"||path.startsWith("file:"))deny("persistent reopening database required");
 if(reopenPin!==null){let st;try{st=statSync(path);}catch{deny("existing anchored reopening registry required");}if(!st.isFile())deny("existing anchored reopening registry required");}
 const db=new DatabaseSync(path);
 try{
 db.exec("PRAGMA busy_timeout=5000; PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
 const expectedSchema=Object.freeze(["CREATE TABLE parser_reopening_challenges_v280(challenge TEXT PRIMARY KEY, expected TEXT NOT NULL, first_pin TEXT NOT NULL, second_pin TEXT NOT NULL, issued_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, consumed_ms INTEGER, claim_digest TEXT, CHECK(first_pin<>second_pin), CHECK(expires_ms>issued_ms), CHECK((consumed_ms IS NULL)=(claim_digest IS NULL))) STRICT","CREATE TABLE parser_reopening_writer_policy_v280(id INTEGER PRIMARY KEY CHECK(id=1), activation_checkpoint TEXT NOT NULL CHECK(length(activation_checkpoint)=64)) STRICT","CREATE TRIGGER parser_reopening_policy_no_update_v280 BEFORE UPDATE ON parser_reopening_writer_policy_v280 BEGIN SELECT RAISE(ABORT,'DENY: immutable reopening writer policy'); END","CREATE TRIGGER parser_reopening_policy_no_delete_v280 BEFORE DELETE ON parser_reopening_writer_policy_v280 BEGIN SELECT RAISE(ABORT,'DENY: immutable reopening writer policy'); END","CREATE TRIGGER parser_reopening_policy_no_replace_v280 BEFORE INSERT ON parser_reopening_writer_policy_v280 WHEN EXISTS(SELECT 1 FROM parser_reopening_writer_policy_v280) BEGIN SELECT RAISE(ABORT,'DENY: immutable reopening writer policy'); END"].sort());
 function verifySchema(){
  const rows=db.prepare("SELECT type,name,tbl_name,sql FROM main.sqlite_schema WHERE tbl_name IN ('parser_reopening_challenges_v280','parser_reopening_writer_policy_v280') ORDER BY name").all();
  const actual=rows.filter(r=>r.sql!==null).map(r=>r.sql).sort(),auto=rows.filter(r=>r.sql===null);
  if(actual.length!==expectedSchema.length||actual.some((v,i)=>v!==expectedSchema[i])||auto.length!==1||auto[0].type!=="index"||auto[0].name!=="sqlite_autoindex_parser_reopening_challenges_v280_1"||auto[0].tbl_name!=="parser_reopening_challenges_v280")deny("protected reopening writer schema mismatch");
 }
 // Bootstrap only if no protected objects exist; never repair a partial schema.
 db.exec("BEGIN IMMEDIATE");
 try{
  const existing=db.prepare("SELECT name FROM main.sqlite_schema WHERE tbl_name IN ('parser_reopening_challenges_v280','parser_reopening_writer_policy_v280') OR name IN ('parser_reopening_challenges_v280','parser_reopening_writer_policy_v280','parser_reopening_policy_no_update_v280','parser_reopening_policy_no_delete_v280','parser_reopening_policy_no_replace_v280') LIMIT 1").get();
  if(!existing){if(reopenPin!==null)deny("existing anchored reopening schema required");for(const sql of expectedSchema)db.exec(sql);}
  verifySchema();
  if(reopenPin!==null){
   const state=inspectTransaction(db);
   if(state.checkpointDigest!==reopenPin)deny("reopening reopen checkpoint anchor mismatch");
   if(state.persistentAnchoredWriterRequired!==true)deny("active persistent reopening writer policy required");
  }
  db.exec("COMMIT");
 }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 const policyRead=db.prepare("SELECT activation_checkpoint FROM main.parser_reopening_writer_policy_v280 WHERE id=1");
 const policyInsert=db.prepare("INSERT INTO main.parser_reopening_writer_policy_v280(id,activation_checkpoint) VALUES(1,?)");
 function enforcePolicy(checkpointPin){
  verifySchema();
  const policy=policyRead.get();
  if(policy){hex(policy.activation_checkpoint);if(checkpointPin===null)deny("persistent anchored reopening writer required");}
 }
 const insert=db.prepare("INSERT INTO main.parser_reopening_challenges_v280(challenge,expected,first_pin,second_pin,issued_ms,expires_ms) VALUES(?,?,?,?,?,?)");
 const select=db.prepare("SELECT expected,first_pin,second_pin,issued_ms,expires_ms,consumed_ms FROM main.parser_reopening_challenges_v280 WHERE challenge=?");
 const consumeRow=db.prepare("UPDATE main.parser_reopening_challenges_v280 SET consumed_ms=?,claim_digest=? WHERE challenge=? AND consumed_ms IS NULL AND issued_ms<=? AND expires_ms>?");
 let closed=false;
 function active(){if(closed)deny("reopening registry closed");}
 function issueInternal(context,firstPin,secondPin,ttlMs,checkpointPin){
  active();const c=snapshot(context,FIELDS),a=hex(firstPin),b=hex(secondPin);
  if(a===b)deny("distinct reopening pins required");
  if(!Number.isSafeInteger(ttlMs)||ttlMs<1||ttlMs>300000)deny("invalid reopening challenge lifetime");
  db.exec("BEGIN IMMEDIATE");
  try{
  const before=checkpointPin===null?null:inspectTransaction(db);
  if(before!==null&&before.checkpointDigest!==checkpointPin)deny("reopening transaction checkpoint anchor mismatch");
   enforcePolicy(checkpointPin);
  const issued=now(),reopeningChallenge=randomBytes(32).toString("hex"),expected=Object.freeze({...c,reopeningChallenge});
  if(!Number.isSafeInteger(issued)||issued<0||!Number.isSafeInteger(issued+ttlMs))deny("invalid reopening clock");
  if(insert.run(reopeningChallenge,JSON.stringify(expected),a,b,issued,issued+ttlMs).changes!==1)deny("reopening challenge issuance conflict");
  const after=before===null?null:inspectTransaction(db);
  if(after!==null&&(after.rowsChecked!==before.rowsChecked+1||after.consumedChallenges!==before.consumedChallenges||after.checkpointDigest===before.checkpointDigest))deny("reopening transaction checkpoint transition mismatch");
  db.exec("COMMIT");
  return Object.freeze({expected,issuedMs:issued,expiresMs:issued+ttlMs,...(before===null?{}:{previousCheckpointDigest:before.checkpointDigest,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true}),authorization:"DENY",executionAllowed:false,releaseAllowed:false});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 function issue(context,firstPin,secondPin,ttlMs=60000){if(strict)deny("anchored reopening writer required");return issueInternal(context,firstPin,secondPin,ttlMs,null);}
 function issueAnchored(context,firstPin,secondPin,expectedCheckpointDigest,ttlMs=60000){return issueInternal(context,firstPin,secondPin,ttlMs,hex(expectedCheckpointDigest));}
 function consumeInternal(record,witnesses,checkpointPin){
  active();const r=snapshot(record,[...FIELDS,"reopeningChallenge"]);
  db.exec("BEGIN IMMEDIATE");
  try{
   const before=checkpointPin===null?null:inspectTransaction(db);
   if(before!==null&&before.checkpointDigest!==checkpointPin)deny("reopening transaction checkpoint anchor mismatch");
   enforcePolicy(checkpointPin);
   const row=select.get(r.reopeningChallenge),start=now();
   if(!row)deny("unknown reopening challenge");
   if(row.consumed_ms!==null)deny("reopening challenge already consumed");
   if(!Number.isSafeInteger(start)||!Number.isSafeInteger(row.issued_ms)||!Number.isSafeInteger(row.expires_ms)||row.issued_ms<0||row.expires_ms<=row.issued_ms||row.expires_ms-row.issued_ms>300000||start<row.issued_ms||start>=row.expires_ms)deny("reopening challenge outside validity window");
   if(typeof row.expected!=="string"||row.expected.length>4096)deny("invalid stored reopening context");
   const expected=snapshot(JSON.parse(row.expected),[...FIELDS,"reopeningChallenge"]);
   if(expected.reopeningChallenge!==r.reopeningChallenge)deny("reopening registry binding mismatch");
   const result=verifyReopening(expected,r,hex(row.first_pin),hex(row.second_pin),witnesses),end=now();
   if(!Number.isSafeInteger(end)||end<start||end>=row.expires_ms)deny("reopening challenge outside validity window");
   if(consumeRow.run(end,result.claimDigest,r.reopeningChallenge,end,end).changes!==1)deny("reopening challenge consumption conflict");
   const after=before===null?null:inspectTransaction(db);
   if(after!==null&&(after.rowsChecked!==before.rowsChecked||after.consumedChallenges!==before.consumedChallenges+1||after.checkpointDigest===before.checkpointDigest))deny("reopening transaction checkpoint transition mismatch");
   db.exec("COMMIT");
   return Object.freeze({...result,...(before===null?{}:{previousCheckpointDigest:before.checkpointDigest,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true}),verdict:"LOCALLY_CONSUMED_DUAL_SIGNED_REOPENING_CLAIM_ONLY",localReopeningChallengeConsumptionVerified:true,localReopeningChallengeWindowVerified:true,databaseRollbackProtectionVerified:false,reopeningExecutionAllowed:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 // The caller must independently retain and authenticate the current checkpoint.
 function consume(record,witnesses){if(strict)deny("anchored reopening writer required");return consumeInternal(record,witnesses,null);}
 function consumeAnchored(record,witnesses,expectedCheckpointDigest){return consumeInternal(record,witnesses,hex(expectedCheckpointDigest));}
 function activateAnchoredPolicy(expectedCheckpointDigest){
  active();const pin=hex(expectedCheckpointDigest);
  db.exec("BEGIN IMMEDIATE");
  try{
   if(policyRead.get())deny("persistent reopening writer policy already active");
   const before=inspectTransaction(db);
   if(before.checkpointDigest!==pin)deny("reopening transaction checkpoint anchor mismatch");
   verifySchema();
   if(policyInsert.run(pin).changes!==1)deny("reopening writer policy activation conflict");
   const after=inspectTransaction(db);
   if(after.persistentAnchoredWriterRequired!==true||after.activationCheckpointDigest!==pin||after.rowsChecked!==before.rowsChecked||after.consumedChallenges!==before.consumedChallenges||after.checkpointDigest===before.checkpointDigest)deny("reopening writer policy checkpoint transition mismatch");
   db.exec("COMMIT");
   return Object.freeze({persistentAnchoredWriterRequired:true,activationCheckpointDigest:pin,previousCheckpointDigest:before.checkpointDigest,nextCheckpointDigest:after.checkpointDigest,transactionCheckpointBindingVerified:true,externalAnchorIndependentlyAuthenticated:false,databaseRollbackProtectionVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
  }catch(e){try{db.exec("ROLLBACK");}catch{}throw e;}
 }
 function close(){if(!closed){db.close();closed=true;}}
 return Object.freeze({issue,issueAnchored,consume,consumeAnchored,activateAnchoredPolicy,close});
 }catch(e){db.close();throw e;}
}
// Strict mode is handle-scoped; persistent policy is checked by every updated writer.
// Older binaries, privileged SQL and database replacement are outside this boundary.
function open(path){return openInternal(path,false);}
function openStrict(path){return openInternal(path,true);}
// Caller must independently authenticate the current checkpoint and control the path.
function reopenAnchored(path,expectedCheckpointDigest){return openInternal(path,true,hex(expectedCheckpointDigest));}
module.exports={DOMAIN,open,openStrict,reopenAnchored};
