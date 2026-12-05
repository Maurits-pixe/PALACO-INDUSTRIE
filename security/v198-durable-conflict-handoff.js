"use strict";
// PALACO INDUSTRIE v198: durable evidence-only split-view conflict register.
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const {canonicalFile}=require("./v192-path-guard");
const {verifyHistory}=require("./v197-witness-receipt-continuity");
const DOMAIN="PALACO-INDUSTRIE/v198/durable-conflict-handoff/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(why){throw new Error("DENY: "+why);}
function id(x){if(typeof x!=="string"||!ID.test(x))deny("invalid identity");return x;}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid digest");return x;}
function integer(x){if(!Number.isSafeInteger(x)||x<0)deny("invalid sequence");return x;}
function sha(value){return createHash("sha256").update(typeof value==="string"?value:JSON.stringify(value)).digest("hex");}
function genesis(registerId){return sha([DOMAIN,"GENESIS",id(registerId)]);}
function step(seq,prior,evidenceDigest,incidentId){
 return sha([DOMAIN,"ENTRY",integer(seq),digest(prior),digest(evidenceDigest),digest(incidentId)]);
}
function conflict(historyA,historyB,trust,pinA,pinB){
 const left=verifyHistory(historyA,trust,pinA),right=verifyHistory(historyB,trust,pinB);
 if(left.registryId!==right.registryId||left.witnessId===right.witnessId)
   deny("two separate witness histories required");
 const seen=new Map(left.records.map(r=>[r.epoch,r.policyHead]));
 const differing=right.records.filter(r=>seen.has(r.epoch)&&seen.get(r.epoch)!==r.policyHead);
 if(differing.length===0)deny("no signed same-epoch conflict");
 const epoch=Math.min(...differing.map(r=>r.epoch));
 return Object.freeze({registryId:left.registryId,epoch,witnesses:[left.witnessId,right.witnessId].sort(),
   leftDigest:left.digest,rightDigest:right.digest});
}
function archiveEvidence(pair,trust){
 let raw;
 try{
   raw=JSON.stringify({pair,trust});
   if(typeof raw!=="string"||Buffer.byteLength(raw)>3000000)deny("oversized or invalid evidence");
   const copied=JSON.parse(raw);
   if(!copied.pair||!copied.trust)deny("missing evidence");
 }catch(e){if(e.message?.startsWith("DENY:"))throw e;deny("unserializable evidence");}
 return raw;
}
function verifyArchived(raw){
 let source;
 try{source=JSON.parse(raw);}catch{deny("invalid evidence archive");}
 const {left,right,leftPin,rightPin}=source.pair;
 return conflict(left,right,source.trust,leftPin,rightPin);
}
function makeIncidentId(details){
 return sha([DOMAIN,"INCIDENT",details.registryId,details.epoch,details.witnesses,
   [details.leftDigest,details.rightDigest].sort()]);
}
class DurableConflictRegister{
 constructor(filename,registerId){
  this.registerId=id(registerId);
  this.db=new DatabaseSync(canonicalFile(filename),{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON");
   this.db.exec(`CREATE TABLE IF NOT EXISTS v198_head(
     id INTEGER PRIMARY KEY CHECK(id=1),registry_id TEXT NOT NULL,
     sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL);
     CREATE TABLE IF NOT EXISTS v198_conflicts(
     sequence INTEGER PRIMARY KEY CHECK(sequence>0),
     incident_id TEXT NOT NULL UNIQUE,
     predecessor TEXT NOT NULL, digest TEXT NOT NULL UNIQUE,
     evidence_digest TEXT NOT NULL, evidence_json TEXT NOT NULL);`);
  }catch(e){this.db.close();throw e;}
 }
 close(){this.db.close();}
 head(){
  const row=this.db.prepare("SELECT * FROM v198_head WHERE id=1").get();
  if(!row)return null;
  if(row.registry_id!==this.registerId||!Number.isSafeInteger(row.sequence)||row.sequence<0||
     typeof row.digest!=="string"||!HEX.test(row.digest))deny("invalid persisted head");
  return Object.freeze({sequence:row.sequence,digest:row.digest});
 }
 bootstrap(externalGenesis){
  if(digest(externalGenesis)!==genesis(this.registerId))deny("genesis anchor mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v198_head").get().n||
      this.db.prepare("SELECT COUNT(*) AS n FROM v198_conflicts").get().n)
     deny("bootstrap replay or orphaned records");
   this.db.prepare("INSERT INTO v198_head VALUES(1,?,0,?)").run(this.registerId,externalGenesis);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"CONFLICT_REGISTRY_INITIALIZED_ONLY",authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 append(pair,trust,authenticatedPredecessor){
  digest(authenticatedPredecessor);
  const archive=archiveEvidence(pair,trust);
  const details=verifyArchived(archive),incidentId=makeIncidentId(details);
  const evidenceDigest=sha(archive);
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const h=this.head();
   if(!h||h.digest!==authenticatedPredecessor)deny("stale external conflict head");
   if(h.sequence===Number.MAX_SAFE_INTEGER)deny("sequence exhausted");
   if(this.db.prepare("SELECT 1 FROM v198_conflicts WHERE incident_id=?").get(incidentId))
     deny("duplicate conflict replay");
   const seq=h.sequence+1,next=step(seq,h.digest,evidenceDigest,incidentId);
   this.db.prepare("INSERT INTO v198_conflicts VALUES(?,?,?,?,?,?)")
      .run(seq,incidentId,h.digest,next,evidenceDigest,archive);
   const updated=this.db.prepare("UPDATE v198_head SET sequence=?,digest=? WHERE id=1 AND sequence=? AND digest=?")
     .run(seq,next,h.sequence,h.digest);
   if(updated.changes!==1)deny("conflict CAS failed");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_SIGNED_CONFLICT_EVIDENCE_ONLY",
     incidentId,sequence:seq,digest:next,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 audit(authenticatedHead){
  digest(authenticatedHead);this.db.exec("BEGIN");
  try{
   const check=this.db.prepare("PRAGMA integrity_check").all();
   if(check.length!==1||check[0].integrity_check!=="ok")deny("storage integrity failure");
   const head=this.head();
   if(!head||head.digest!==authenticatedHead)deny("authenticated conflict head mismatch");
   const rows=this.db.prepare("SELECT * FROM v198_conflicts ORDER BY sequence").all();
   if(rows.length!==head.sequence)deny("conflict history length mismatch");
   let prior=genesis(this.registerId);
   for(let i=0;i<rows.length;i++){
    const r=rows[i];
    if(r.sequence!==i+1||r.predecessor!==prior||
       sha(r.evidence_json)!==r.evidence_digest)deny("conflict evidence chain corrupted");
    const details=verifyArchived(r.evidence_json);
    if(details.registryId!==this.registerId||makeIncidentId(details)!==r.incident_id||
       step(r.sequence,prior,r.evidence_digest,r.incident_id)!==r.digest)
      deny("conflict record inconsistent with signed history");
    prior=r.digest;
   }
   if(prior!==head.digest)deny("conflict chain head mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"EXTERNAL_ANCHOR_CONFLICT_AUDIT_ONLY",
     sequence:head.sequence,digest:head.digest,authorization:"DENY"});
  }catch(e){this.db.exec("ROLLBACK");throw e;}
 }
 exportHandoff(sequence,recipientId,authenticatedHead){
  id(recipientId);this.audit(authenticatedHead);
  integer(sequence);
  const row=this.db.prepare("SELECT * FROM v198_conflicts WHERE sequence=?").get(sequence);
  if(!row)deny("missing conflict sequence");
  return Object.freeze({domain:DOMAIN,registryId:this.registerId,recipientId,
    registryHead:authenticatedHead,sequence,incidentId:row.incident_id,
    evidenceDigest:row.evidence_digest,evidenceJson:row.evidence_json,
    authorization:"DENY"});
 }
}
function verifyHandoff(handoff,trust,expected){
 if(!handoff||handoff.domain!==DOMAIN||handoff.registryId!==id(expected.registryId)||
    handoff.recipientId!==id(expected.recipientId)||
    handoff.registryHead!==digest(expected.authenticatedHead))deny("handoff identity or anchor mismatch");
 integer(handoff.sequence);digest(handoff.incidentId);
 if(typeof handoff.evidenceJson!=="string"||Buffer.byteLength(handoff.evidenceJson)>3000000||
    sha(handoff.evidenceJson)!==digest(handoff.evidenceDigest))
   deny("handoff archive integrity mismatch");
 const details=verifyArchived(handoff.evidenceJson);
 // Trust should originate from independently authenticated caller, never the archive alone.
 if(JSON.stringify(JSON.parse(handoff.evidenceJson).trust)!==JSON.stringify(trust))
   deny("handoff supplied witness policy differs");
 if(details.registryId!==handoff.registryId||makeIncidentId(details)!==handoff.incidentId)
   deny("handoff incident mismatch");
 return Object.freeze({verdict:"OFFLINE_CONFLICT_HANDOFF_EVIDENCE_ONLY",
   incidentId:handoff.incidentId,authorization:"DENY"});
}
module.exports={DOMAIN,genesis,step,conflict,makeIncidentId,DurableConflictRegister,verifyHandoff};
