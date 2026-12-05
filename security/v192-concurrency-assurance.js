"use strict";
// PALACO INDUSTRIE v192 — local SQLite intent concurrency guard.
// This component records candidate intents only; it cannot grant authority.
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const {canonicalFile}=require("./v192-path-guard");
const DOMAIN="PALACO-INDUSTRIE/v192/concurrency-assurance/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function hash(parts){return createHash("sha256").update(JSON.stringify([DOMAIN,...parts])).digest("hex");}
function checkHash(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function checkId(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identifier");return x;}
function genesis(registerId){return hash(["GENESIS",checkId(registerId)]);}
function step(seq,prev,requestId,intent){return hash(["INTENT",seq,prev,requestId,intent]);}
class ConcurrencyAssurance {
  constructor(filename,registerId){
    this.registerId=checkId(registerId);
    this.db=new DatabaseSync(canonicalFile(filename),{timeout:3000});
    try{
      this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON");
      this.db.exec(`CREATE TABLE IF NOT EXISTS v192_head (
        id INTEGER PRIMARY KEY CHECK(id=1), registry_id TEXT NOT NULL,
        seq INTEGER NOT NULL CHECK(seq>=0), digest TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS v192_intents (
        seq INTEGER PRIMARY KEY CHECK(seq>0), request_id TEXT NOT NULL UNIQUE,
        intent_digest TEXT NOT NULL, predecessor TEXT NOT NULL,
        digest TEXT NOT NULL UNIQUE);`);
    }catch(error){this.db.close();throw error;}
  }
  close(){this.db.close();}
  head(){
    const row=this.db.prepare("SELECT * FROM v192_head WHERE id=1").get();
    if(!row)return null;
    if(row.registry_id!==this.registerId||!Number.isSafeInteger(row.seq)||row.seq<0||
       !HEX.test(row.digest))deny("invalid register head");
    return Object.freeze({sequence:row.seq,digest:row.digest});
  }
  bootstrap(authenticatedGenesis){
    checkHash(authenticatedGenesis);
    if(authenticatedGenesis!==genesis(this.registerId))deny("genesis anchor mismatch");
    this.db.exec("BEGIN IMMEDIATE");
    try{
      if(this.db.prepare("SELECT COUNT(*) AS n FROM v192_head").get().n||
         this.db.prepare("SELECT COUNT(*) AS n FROM v192_intents").get().n)
        deny("bootstrap replay or orphaned records");
      this.db.prepare("INSERT INTO v192_head VALUES(1,?,0,?)")
        .run(this.registerId,authenticatedGenesis);
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"INITIALIZED_ONLY",digest:authenticatedGenesis});
    }catch(e){this.db.exec("ROLLBACK");throw e;}
  }
  record(requestId,intentDigest,authenticatedPrevious){
    checkId(requestId);checkHash(intentDigest);checkHash(authenticatedPrevious);
    this.db.exec("BEGIN IMMEDIATE");
    try{
      const head=this.head();
      if(!head||head.digest!==authenticatedPrevious)deny("stale external predecessor");
      if(head.sequence===Number.MAX_SAFE_INTEGER)deny("sequence exhausted");
      if(this.db.prepare("SELECT 1 FROM v192_intents WHERE request_id=?").get(requestId))
        deny("request replay");
      const sequence=head.sequence+1;
      const digest=step(sequence,head.digest,requestId,intentDigest);
      this.db.prepare("INSERT INTO v192_intents VALUES(?,?,?,?,?)")
        .run(sequence,requestId,intentDigest,head.digest,digest);
      const n=this.db.prepare("UPDATE v192_head SET seq=?, digest=? WHERE id=1 AND seq=? AND digest=?")
        .run(sequence,digest,head.sequence,head.digest);
      if(n.changes!==1)deny("head compare-and-swap failed");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"INTENT_RECORDED_ONLY",sequence,digest,authorization:"DENY"});
    }catch(e){this.db.exec("ROLLBACK");throw e;}
  }
  audit(authenticatedHead){
    checkHash(authenticatedHead);
    this.db.exec("BEGIN");
    try{
      const check=this.db.prepare("PRAGMA integrity_check").all();
      if(check.length!==1||check[0].integrity_check!=="ok")deny("storage corruption");
      const h=this.head();
      if(!h||h.digest!==authenticatedHead)deny("external head mismatch");
      const rows=this.db.prepare("SELECT * FROM v192_intents ORDER BY seq").all();
      if(rows.length!==h.sequence)deny("history length mismatch");
      let previous=genesis(this.registerId);
      const ids=new Set();
      for(let i=0;i<rows.length;i++){
        const r=rows[i];
        if(r.seq!==i+1||r.predecessor!==previous||!ID.test(r.request_id)||
           !HEX.test(r.intent_digest)||ids.has(r.request_id)||
           r.digest!==step(r.seq,previous,r.request_id,r.intent_digest))
          deny("history corruption");
        ids.add(r.request_id);previous=r.digest;
      }
      if(previous!==h.digest)deny("history head mismatch");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"EXTERNAL_HEAD_AUDIT_ONLY",sequence:h.sequence,digest:h.digest,authorization:"DENY"});
    }catch(e){this.db.exec("ROLLBACK");throw e;}
  }
}
module.exports={ConcurrencyAssurance,genesis,step};
