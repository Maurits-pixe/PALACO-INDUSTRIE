"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyIncidentHandoff}=require("./v190-signed-equivocation-handoff");

const DOMAIN="PALACO-INDUSTRIE/v191/durable-incident-registry/1";
const HEX=/^[0-9a-f]{64}$/;
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
function deny(message){throw new Error("DENY: "+message);}
function sha(value){return createHash("sha256").update(value).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external register anchor");}
function canonicalFile(filename){
  if(typeof filename!=="string"||!path.isAbsolute(filename)||filename===":memory:"){
    deny("trusted absolute database filename required");
  }
  const dir=path.dirname(filename);
  if(fs.realpathSync.native(dir)!==dir)deny("noncanonical database directory");
  const st=fs.lstatSync(dir);
  if(!st.isDirectory()||st.isSymbolicLink())deny("unsafe database directory");
  try{
    const file=fs.lstatSync(filename);
    if(!file.isFile()||file.isSymbolicLink())deny("unsafe database file");
  }catch(error){if(error.code!=="ENOENT")throw error;}
  return filename;
}
function genesis(registryId){
  if(typeof registryId!=="string"||!ID.test(registryId))deny("invalid registry identity");
  return sha(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",registryId]),"utf8"));
}
function entryDigest(sequence,previousDigest,incidentDigest,evidenceDigest){
  if(!Number.isSafeInteger(sequence)||sequence<1||sequence>Number.MAX_SAFE_INTEGER||
     ![previousDigest,incidentDigest,evidenceDigest].every(x=>typeof x==="string"&&HEX.test(x))){
    deny("invalid registry entry");
  }
  return sha(Buffer.from(JSON.stringify([DOMAIN,"ENTRY",sequence,
    previousDigest,incidentDigest,evidenceDigest]),"utf8"));
}
function archiveEvidence(bundle,trust){
  // Evidence and independently supplied trust metadata are preserved as exact
  // JSON bytes, not a mutable reference. The caller must provide JSON records.
  let archive;
  try{
    archive=JSON.stringify({bundle,trust});
    if(typeof archive!=="string"||Buffer.byteLength(archive,"utf8")>2000000){
      deny("invalid or oversized evidence archive");
    }
    const value=JSON.parse(archive);
    if(!value||!value.bundle||!value.trust)deny("missing evidence archive");
  }catch(error){
    if(error.message.startsWith("DENY:"))throw error;
    deny("evidence cannot be archived as JSON");
  }
  return archive;
}
class DurableIncidentRegistry {
  constructor(filename,registryId){
    this.registryId=registryId;
    this.genesisDigest=genesis(registryId);
    this.db=new DatabaseSync(canonicalFile(filename),{timeout:3000});
    try{
      this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS v191_head (
          id INTEGER PRIMARY KEY CHECK(id=1),registry_id TEXT NOT NULL,
          sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS v191_incidents (
          sequence INTEGER PRIMARY KEY CHECK(sequence>0),
          previous_digest TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
          incident_digest TEXT NOT NULL UNIQUE,
          observer_id TEXT NOT NULL,divergent_epoch INTEGER NOT NULL,
          evidence_digest TEXT NOT NULL,evidence_json TEXT NOT NULL,
          UNIQUE(observer_id,divergent_epoch)
        );
        CREATE TABLE IF NOT EXISTS v191_receipts (
          incident_digest TEXT NOT NULL,reviewer_id TEXT NOT NULL,
          signature TEXT NOT NULL,
          PRIMARY KEY(incident_digest,reviewer_id),
          FOREIGN KEY(incident_digest) REFERENCES v191_incidents(incident_digest)
        );
      `);
    }catch(error){this.db.close();throw error;}
  }
  close(){this.db.close();}
  head(){
    const row=this.db.prepare("SELECT * FROM v191_head WHERE id=1").get();
    if(!row)return null;
    if(row.registry_id!==this.registryId||!Number.isSafeInteger(row.sequence)||
       row.sequence<0||typeof row.digest!=="string"||!HEX.test(row.digest)){
      deny("invalid persisted register head");
    }
    return Object.freeze({sequence:row.sequence,digest:row.digest});
  }
  bootstrap(authenticatedGenesisDigest){
    digest(authenticatedGenesisDigest);
    if(authenticatedGenesisDigest!==this.genesisDigest)deny("external genesis anchor mismatch");
    this.db.exec("BEGIN IMMEDIATE");
    try{
      if(this.db.prepare("SELECT COUNT(*) AS n FROM v191_head").get().n!==0||
         this.db.prepare("SELECT COUNT(*) AS n FROM v191_incidents").get().n!==0||
         this.db.prepare("SELECT COUNT(*) AS n FROM v191_receipts").get().n!==0){
        deny("register already initialized or contains orphaned records");
      }
      this.db.prepare("INSERT INTO v191_head(id,registry_id,sequence,digest) VALUES(1,?,?,?)")
        .run(this.registryId,0,this.genesisDigest);
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"REGISTRY_INITIALIZED_ONLY",digest:this.genesisDigest});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  append(bundle,trust,authenticatedPreviousHead){
    digest(authenticatedPreviousHead);
    // Verify the actual split view and investigator + TWO reviewer signatures.
    const checked=verifyIncidentHandoff(bundle,trust);
    const archive=archiveEvidence(bundle,trust),evidenceDigest=sha(Buffer.from(archive,"utf8"));
    this.db.exec("BEGIN IMMEDIATE");
    try{
      const head=this.head();
      if(!head||head.digest!==authenticatedPreviousHead)deny("stale or unauthenticated register head");
      if(head.sequence===Number.MAX_SAFE_INTEGER)deny("register sequence exhausted");
      const sequence=head.sequence+1;
      const next=entryDigest(sequence,head.digest,checked.incidentDigest,evidenceDigest);
      this.db.prepare(`INSERT INTO v191_incidents
        (sequence,previous_digest,digest,incident_digest,observer_id,divergent_epoch,evidence_digest,evidence_json)
        VALUES(?,?,?,?,?,?,?,?)`).run(sequence,head.digest,next,checked.incidentDigest,
          checked.observerId,checked.divergentEpoch,evidenceDigest,archive);
      for(const receipt of bundle.receipts){
        this.db.prepare(`INSERT INTO v191_receipts(incident_digest,reviewer_id,signature)
          VALUES(?,?,?)`).run(checked.incidentDigest,receipt.reviewerId,receipt.signature);
      }
      const updated=this.db.prepare(`UPDATE v191_head SET sequence=?,digest=?
        WHERE id=1 AND sequence=? AND digest=?`)
        .run(sequence,next,head.sequence,head.digest);
      if(updated.changes!==1)deny("conditional incident register update failed");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"DURABLE_INCIDENT_RECORDED_ONLY",
        incidentDigest:checked.incidentDigest,sequence,digest:next});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  audit(authenticatedHeadDigest){
    digest(authenticatedHeadDigest);
    this.db.exec("BEGIN");
    try{
      const integrity=this.db.prepare("PRAGMA integrity_check").all();
      if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite integrity check failed");
      const heads=this.db.prepare("SELECT * FROM v191_head").all();
      if(heads.length!==1||heads[0].id!==1||heads[0].registry_id!==this.registryId){
        deny("register identity or head cardinality mismatch");
      }
      const head=heads[0];
      if(head.digest!==authenticatedHeadDigest)deny("register head differs from authenticated external anchor");
      const rows=this.db.prepare("SELECT * FROM v191_incidents ORDER BY sequence").all();
      if(rows.length!==head.sequence)deny("incident history length mismatch");
      const receipts=this.db.prepare("SELECT * FROM v191_receipts").all();
      if(receipts.length!==rows.length*2)deny("missing or surplus reviewer receipts");
      let previous=this.genesisDigest;
      for(let i=0;i<rows.length;i++){
        const row=rows[i];
        if(row.sequence!==i+1||row.previous_digest!==previous||
           sha(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
           entryDigest(row.sequence,row.previous_digest,row.incident_digest,row.evidence_digest)!==row.digest){
          deny("incident chain or evidence archive corrupted");
        }
        let stored;
        try{stored=JSON.parse(row.evidence_json);}catch{deny("unreadable incident evidence archive");}
        const verified=verifyIncidentHandoff(stored.bundle,stored.trust);
        if(verified.incidentDigest!==row.incident_digest||verified.observerId!==row.observer_id||
           verified.divergentEpoch!==row.divergent_epoch)deny("incident record conflicts with evidence");
        const matching=receipts.filter(r=>r.incident_digest===row.incident_digest);
        if(matching.length!==2||matching.some(r=>!stored.bundle.receipts.some(
          s=>s.reviewerId===r.reviewer_id&&s.signature===r.signature))){
          deny("stored reviewer receipt mismatch");
        }
        previous=row.digest;
      }
      if(previous!==head.digest)deny("incident head/chain mismatch");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"EXTERNAL_ANCHOR_AUDIT_ONLY",
        sequence:head.sequence,digest:head.digest,incidentsChecked:rows.length,
        receiptsChecked:receipts.length});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
}
module.exports={DOMAIN,genesis,entryDigest,DurableIncidentRegistry};
