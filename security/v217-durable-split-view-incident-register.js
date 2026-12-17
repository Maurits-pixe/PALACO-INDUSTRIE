"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {detectHistoricalWitnessSplitView}=require("./v217-historical-witness-split-view-quarantine");
const DOMAIN="PALACO-INDUSTRIE/v217/durable-split-view-incident-register/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid independently authenticated incident head");}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid incident archive identity");
 return hash(JSON.stringify([DOMAIN,"GENESIS",archiveId]));
}
function entryDigest(sequence,prior,evidenceDigest,incidentDigest){
 if(!Number.isSafeInteger(sequence)||sequence<1)deny("invalid incident sequence");
 digest(prior);digest(evidenceDigest);digest(incidentDigest);
 return hash(JSON.stringify([DOMAIN,"ENTRY",sequence,prior,evidenceDigest,incidentDigest]));
}
function safeFile(f){
 if(typeof f!=="string"||!path.isAbsolute(f))deny("absolute incident archive filename required");
 const parent=path.dirname(f),dir=fs.lstatSync(parent);
 if(fs.realpathSync.native(parent)!==parent||!dir.isDirectory()||dir.isSymbolicLink()){
  deny("unsafe incident archive directory");
 }
 try{const st=fs.lstatSync(f);if(!st.isFile()||st.isSymbolicLink())deny("unsafe incident archive file");}
 catch(e){if(e.code!=="ENOENT")throw e;}
 return f;
}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
 (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
 Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid durable incident shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("incident accessor forbidden");
 }
}
function validated(evidence,archiveId){
 exact(evidence,["left","right"]);
 let bytes;try{bytes=JSON.stringify(evidence);}catch{deny("unserializable durable incident");}
 if(typeof bytes!=="string"||Buffer.byteLength(bytes,"utf8")>8000000){
  deny("oversized durable incident evidence");
 }
 let parsed;try{parsed=JSON.parse(bytes);}catch{deny("invalid durable incident bytes");}
 exact(parsed,["left","right"]);
 const report=detectHistoricalWitnessSplitView(parsed.left,parsed.right);
 if(report.archiveId!==archiveId||report.verdict!=="HISTORICAL_WITNESS_SPLIT_VIEW_QUARANTINED"||
  report.authorization!=="DENY"||report.releaseAllowed!==false){
  deny("nonconflicting or wrong-archive incident cannot be recorded");
 }
 return {bytes,report};
}
/**
 * Local incident preservation with external CAS head. Neither a database
 * write nor signed receipts grant GO-13 release authority.
 */
class DurableSplitViewIncidentRegister{
 constructor(filename,archiveId){
  this.archiveId=archiveId;this.filename=safeFile(filename);this.genesisDigest=genesis(archiveId);
  this.db=new DatabaseSync(this.filename,{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;");
   this.db.exec(`CREATE TABLE IF NOT EXISTS v217_head(
    id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
    sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS v217_incidents(
    sequence INTEGER PRIMARY KEY CHECK(sequence>0),
    previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
    evidence_digest TEXT NOT NULL UNIQUE,incident_digest TEXT NOT NULL UNIQUE,
    evidence_json TEXT NOT NULL);`);
  }catch(e){this.db.close();throw e;}
 }
 close(){this.db.close();}
 head(){
  const h=this.db.prepare("SELECT * FROM v217_head WHERE id=1").get();
  if(!h)return null;
  if(h.archive_id!==this.archiveId||!Number.isSafeInteger(h.sequence)||
   h.sequence<0||typeof h.digest!=="string"||!HEX.test(h.digest)){
   deny("invalid persisted incident head");
  }
  return Object.freeze({sequence:h.sequence,digest:h.digest});
 }
 bootstrap(externalGenesis){
  digest(externalGenesis);if(externalGenesis!==this.genesisDigest)deny("external incident genesis mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v217_head").get().n!==0||
    this.db.prepare("SELECT COUNT(*) AS n FROM v217_incidents").get().n!==0){
    deny("incident archive already initialized");
   }
   this.db.prepare("INSERT INTO v217_head VALUES(1,?,0,?)").run(this.archiveId,externalGenesis);
   this.db.exec("COMMIT");return Object.freeze({verdict:"INCIDENT_ARCHIVE_INITIALIZED_ONLY",digest:externalGenesis});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 append(evidence,externalPrevious){
  digest(externalPrevious);
  const proof=validated(evidence,this.archiveId),evidenceDigest=hash(Buffer.from(proof.bytes,"utf8"));
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const h=this.head();
   if(!h||h.digest!==externalPrevious)deny("stale independently authenticated incident head");
   if(h.sequence===Number.MAX_SAFE_INTEGER)deny("incident sequence exhausted");
   if(this.db.prepare("SELECT 1 FROM v217_incidents WHERE incident_digest=?")
    .get(proof.report.incidentDigest))deny("duplicate incident replay");
   const sequence=h.sequence+1,next=entryDigest(sequence,h.digest,evidenceDigest,proof.report.incidentDigest);
   this.db.prepare(`INSERT INTO v217_incidents
    (sequence,previous_digest,digest,evidence_digest,incident_digest,evidence_json)
    VALUES(?,?,?,?,?,?)`).run(sequence,h.digest,next,evidenceDigest,proof.report.incidentDigest,proof.bytes);
   if(this.db.prepare(`UPDATE v217_head SET sequence=?,digest=?
    WHERE id=1 AND sequence=? AND digest=?`)
    .run(sequence,next,h.sequence,h.digest).changes!==1)deny("incident head CAS failure");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"SPLIT_VIEW_INCIDENT_QUARANTINED_ONLY",
    sequence,digest:next,incidentDigest:proof.report.incidentDigest,releaseAllowed:false});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(externalHead){
  digest(externalHead);this.db.exec("BEGIN");
  try{
   const check=this.db.prepare("PRAGMA integrity_check").all();
   if(check.length!==1||check[0].integrity_check!=="ok")deny("SQLite incident integrity failed");
   const heads=this.db.prepare("SELECT * FROM v217_head").all();
   if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==this.archiveId||
    !Number.isSafeInteger(heads[0].sequence)||heads[0].sequence<0){
    deny("invalid historical incident header");
   }
   const rows=this.db.prepare("SELECT * FROM v217_incidents ORDER BY sequence").all();
   if(rows.length!==heads[0].sequence)deny("incident truncation or surplus detected");
   let prior=this.genesisDigest;
   for(let i=0;i<rows.length;i++){
    const row=rows[i];
    if(row.sequence!==i+1||row.previous_digest!==prior||
     typeof row.evidence_json!=="string"||
     hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
     row.digest!==entryDigest(row.sequence,prior,row.evidence_digest,row.incident_digest)){
     deny("historical incident chain corrupted");
    }
    let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("unreadable historical incident");}
    const proof=validated(raw,this.archiveId);
    if(proof.bytes!==row.evidence_json||proof.report.incidentDigest!==row.incident_digest){
     deny("historical incident evidence mismatch");
    }
    prior=row.digest;
   }
   if(prior!==heads[0].digest||prior!==externalHead)deny("external incident archive head mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"INDEPENDENT_HISTORICAL_SPLIT_VIEW_INCIDENT_AUDIT_ONLY",
    incidentsChecked:rows.length,digest:prior,releaseAllowed:false});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
}
module.exports={DOMAIN,genesis,entryDigest,DurableSplitViewIncidentRegister};
