"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {createCustodyChallenge,responsePayload}=require("./v221-independent-custody-challenge-response");
const DOMAIN="PALACO-INDUSTRIE/v222/durable-challenge/1";
function deny(s){throw new Error("DENY: "+s);}
function safeFile(f){
 if(typeof f!=="string"||!path.isAbsolute(f)||path.normalize(f)!==f)deny("absolute canonical registry path required");
 const parent=path.dirname(f);
 if(fs.realpathSync.native(parent)!==parent||!fs.lstatSync(parent).isDirectory())deny("unsafe registry directory");
 try{const s=fs.lstatSync(f);if(!s.isFile()||s.isSymbolicLink()||s.nlink!==1)deny("unsafe registry file");}catch(e){if(e.code!=="ENOENT")throw e;}
 return f;
}
function binding(challenge){
 return createHash("sha256").update(DOMAIN).update("\0").update(responsePayload(challenge,"registry")).digest("hex");
}
class DurableCustodyChallengeRegistry{
 #db;
 constructor(filename){
 this.#db=new DatabaseSync(safeFile(filename),{timeout:3000});
 try{this.#db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF; CREATE TABLE IF NOT EXISTS v222_challenges(nonce TEXT PRIMARY KEY NOT NULL, binding TEXT NOT NULL, state TEXT NOT NULL CHECK(state IN ('ISSUED','CONSUMED'))); CREATE TABLE IF NOT EXISTS v229_outcomes(nonce TEXT PRIMARY KEY NOT NULL,binding TEXT NOT NULL,outcome TEXT NOT NULL CHECK(outcome IN ('PENDING','VERIFIED','REJECTED')));");}catch(e){this.#db.close();throw e;}
 }
 close(){this.#db.close();}
 #transaction(fn){
 this.#db.exec("BEGIN IMMEDIATE");
 try{const result=fn();this.#db.exec("COMMIT");return result;}catch(e){this.#db.exec("ROLLBACK");throw e;}
 }
 // Never resume an old in-memory challenge after a restart. A failed
 // verification burns the nonce; consumption commits before verification.
 issue(...args){
 const session=createCustodyChallenge(...args),challenge=session.challenge,bound=binding(challenge);
 this.#transaction(()=>{
 if(this.#db.prepare("SELECT nonce FROM v222_challenges WHERE nonce=?").get(challenge.nonce))deny("duplicate challenge nonce");
 this.#db.prepare("INSERT INTO v222_challenges VALUES(?,?,'ISSUED')").run(challenge.nonce,bound);
 });
 const complete=responses=>{
 this.#transaction(()=>{
 const result=this.#db.prepare("UPDATE v222_challenges SET state='CONSUMED' WHERE nonce=? AND binding=? AND state='ISSUED'").run(challenge.nonce,bound);
 if(result.changes!==1)deny("challenge missing, altered or consumed");
 this.#db.prepare("INSERT INTO v229_outcomes VALUES(?,?,\'PENDING\')").run(challenge.nonce,bound);
 });
 let verified;
 try{verified=session.complete(responses);}catch(e){this.#finishOutcome(challenge.nonce,bound,"REJECTED");throw e;}
 this.#finishOutcome(challenge.nonce,bound,"VERIFIED");
 return Object.freeze({...verified,durableConsumptionRecorded:true,authorization:"DENY",releaseAllowed:false});
 };
 return Object.freeze({challenge,complete});
 }
 #finishOutcome(nonce,bound,outcome){
 this.#transaction(()=>{
 if(this.#db.prepare("UPDATE v229_outcomes SET outcome=? WHERE nonce=? AND binding=? AND outcome='PENDING'").run(outcome,nonce,bound).changes!==1)deny("outcome continuity failure");
 });
 }
 outcome(challenge){
 const bound=this.assertConsumed(challenge);
 const row=this.#db.prepare("SELECT binding,outcome FROM v229_outcomes WHERE nonce=?").get(challenge.nonce);
 if(!row||row.binding!==bound||!["PENDING","VERIFIED","REJECTED"].includes(row.outcome))deny("outcome missing or altered");
 return row.outcome;
 }
 assertRejected(challenge){
 const bound=this.assertConsumed(challenge);
 if(this.outcome(challenge)!=="REJECTED")deny("challenge rejection not established");
 return bound;
 }
 assertConsumed(challenge){
 const bound=binding(challenge);
 const row=this.#db.prepare("SELECT binding,state FROM v222_challenges WHERE nonce=?").get(challenge.nonce);
 if(!row||row.binding!==bound||row.state!=="CONSUMED")deny("challenge consumption not reconciled");
 return bound;
 }
 status(nonce){
 if(typeof nonce!=="string"||!/^[a-f0-9]{64}$/.test(nonce))deny("invalid nonce");
 const row=this.#db.prepare("SELECT state FROM v222_challenges WHERE nonce=?").get(nonce);
 return row?row.state:null;
 }
}
module.exports={DOMAIN,DurableCustodyChallengeRegistry};
