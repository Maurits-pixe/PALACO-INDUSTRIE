"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyRecoveryReceipts}=require("./v198-independent-recovery-receipts");

const DOMAIN="PALACO-INDUSTRIE/v199/durable-recovery-receipt-archive/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function hash(data){return createHash("sha256").update(data).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external archive digest");}
function genesis(archiveId){
 if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
 return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function entryDigest(sequence,prior,evidenceDigest,publicationsCount){
 if(!Number.isSafeInteger(sequence)||sequence<1||
  !Number.isSafeInteger(publicationsCount)||publicationsCount<1){
  deny("invalid archive sequence or count");
 }
 digest(prior);digest(evidenceDigest);
 return hash(Buffer.from(JSON.stringify([DOMAIN,"ENTRY",sequence,prior,evidenceDigest,
  publicationsCount]),"utf8"));
}
function validatePath(filename){
 if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute archive path required");
 const dir=path.dirname(filename);
 if(fs.realpathSync.native(dir)!==dir)deny("noncanonical archive directory");
 const parent=fs.lstatSync(dir);
 if(!parent.isDirectory()||parent.isSymbolicLink())deny("unsafe archive parent directory");
 try{
  const file=fs.lstatSync(filename);
  if(!file.isFile()||file.isSymbolicLink())deny("unsafe existing archive file");
 }catch(error){if(error.code!=="ENOENT")throw error;}
 return filename;
}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid recovery archive evidence fields");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("archive evidence accessors forbidden");
 }
}
function validatedEvidence(input){
 exact(input,["bundle","history","archiveId","initialPins","rosterTip","checkpointTip","recipients"]);
 let serialized;
 try{serialized=JSON.stringify(input);}catch{deny("unserializable recovery evidence");}
 if(typeof serialized!=="string"||Buffer.byteLength(serialized,"utf8")>4000000){
  deny("oversized or invalid recovery evidence");
 }
 let parsed;try{parsed=JSON.parse(serialized);}catch{deny("invalid serialized evidence");}
 exact(parsed,["bundle","history","archiveId","initialPins","rosterTip","checkpointTip","recipients"]);
 const result=verifyRecoveryReceipts(parsed.bundle,parsed.history,parsed.archiveId,
  parsed.initialPins,parsed.rosterTip,parsed.checkpointTip,parsed.recipients);
 return {serialized,parsed,result};
}
function receiptLedgerMap(bundle){
 if(!Array.isArray(bundle.recipientLedgers)||bundle.recipientLedgers.length!==2){
  deny("invalid recovery receipt history");
 }
 return new Map(bundle.recipientLedgers.map(l=>[l.recipientId,l]));
}
function strictExtension(previous,current){
 if(previous.archiveId!==current.archiveId||
  JSON.stringify(previous.initialPins)!==JSON.stringify(current.initialPins)){
  deny("recovery archive root identity changed");
 }
 if(JSON.stringify(previous.history)!==JSON.stringify(current.history)||
  previous.rosterTip!==current.rosterTip){
  deny("historical recovery witness roster rewritten");
 }
 const oldP=previous.bundle.publications,newP=current.bundle.publications;
 if(newP.length<=oldP.length)deny("replayed or nonextending publication history");
 for(let i=0;i<oldP.length;i++){
  if(JSON.stringify(oldP[i])!==JSON.stringify(newP[i])){
   deny("historical recovery publication rewritten");
  }
 }
 const oldPins=new Map(previous.recipients.map(p=>[p.id,p]));
 if(current.recipients.length!==oldPins.size)deny("historical recipient roster changed");
 for(const pin of current.recipients){
  const old=oldPins.get(pin.id);
  if(!old||old.publicKeyPem!==pin.publicKeyPem){
   deny("historical recipient key substituted");
  }
 }
 const oldLedgers=receiptLedgerMap(previous.bundle),newLedgers=receiptLedgerMap(current.bundle);
 if(oldLedgers.size!==2||newLedgers.size!==2)deny("duplicate or missing recipient history");
 for(const [id,older] of oldLedgers){
  const newer=newLedgers.get(id);
  if(!newer||newer.receipts.length<=older.receipts.length){
   deny("nonextending historical recipient receipts");
  }
  for(let i=0;i<older.receipts.length;i++){
   if(JSON.stringify(older.receipts[i])!==JSON.stringify(newer.receipts[i])){
    deny("historical recovery receipt rewritten");
   }
  }
 }
}
/**
 * Standalone single-node SQLite prototype. Never trust a head read back from
 * this database as an externally authenticated anchor.
 */
class DurableRecoveryReceiptArchive {
 constructor(filename,archiveId){
  this.archiveId=archiveId;this.genesisDigest=genesis(archiveId);
  this.db=new DatabaseSync(validatePath(filename),{timeout:3000});
  try{
   this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
   this.db.exec(`
    CREATE TABLE IF NOT EXISTS v199_head (
     id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
     sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL
    );
    CREATE TABLE IF NOT EXISTS v199_snapshots (
     sequence INTEGER PRIMARY KEY CHECK(sequence>0),
     previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
     evidence_digest TEXT NOT NULL UNIQUE,
     publications_count INTEGER NOT NULL CHECK(publications_count>0),
     evidence_json TEXT NOT NULL
    );
   `);
  }catch(error){this.db.close();throw error;}
 }
 close(){this.db.close();}
 head(){
  const row=this.db.prepare("SELECT * FROM v199_head WHERE id=1").get();
  if(!row)return null;
  if(row.archive_id!==this.archiveId||!Number.isSafeInteger(row.sequence)||
   row.sequence<0||typeof row.digest!=="string"||!HEX.test(row.digest)){
   deny("invalid persisted recovery archive head");
  }
  return Object.freeze({sequence:row.sequence,digest:row.digest});
 }
 bootstrap(authenticatedGenesisDigest){
  digest(authenticatedGenesisDigest);
  if(authenticatedGenesisDigest!==this.genesisDigest)deny("independent archive genesis mismatch");
  this.db.exec("BEGIN IMMEDIATE");
  try{
   if(this.db.prepare("SELECT COUNT(*) AS n FROM v199_head").get().n!==0||
    this.db.prepare("SELECT COUNT(*) AS n FROM v199_snapshots").get().n!==0){
    deny("recovery archive already initialized or orphaned records");
   }
   this.db.prepare("INSERT INTO v199_head(id,archive_id,sequence,digest) VALUES(1,?,?,?)")
    .run(this.archiveId,0,this.genesisDigest);
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"RECOVERY_RECEIPT_ARCHIVE_INITIALIZED_ONLY",digest:this.genesisDigest});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 append(evidence,externallyAuthenticatedPreviousHead){
  digest(externallyAuthenticatedPreviousHead);
  const checked=validatedEvidence(evidence);
  if(checked.parsed.archiveId!==this.archiveId)deny("recovery archive identity substitution");
  const evidenceDigest=hash(Buffer.from(checked.serialized,"utf8"));
  this.db.exec("BEGIN IMMEDIATE");
  try{
   const head=this.head();
   if(!head||head.digest!==externallyAuthenticatedPreviousHead){
    deny("stale or unauthenticated recovery archive predecessor");
   }
   if(head.sequence===Number.MAX_SAFE_INTEGER)deny("recovery archive sequence exhausted");
   if(head.sequence>0){
    const old=this.db.prepare("SELECT evidence_json FROM v199_snapshots WHERE sequence=?")
     .get(head.sequence);
    if(!old)deny("missing previous recovery receipt evidence");
    strictExtension(JSON.parse(old.evidence_json),checked.parsed);
   }
   const nextSeq=head.sequence+1;
   const next=entryDigest(nextSeq,head.digest,evidenceDigest,checked.result.publicationsChecked);
   this.db.prepare(`INSERT INTO v199_snapshots
    (sequence,previous_digest,digest,evidence_digest,publications_count,evidence_json)
    VALUES(?,?,?,?,?,?)`).run(nextSeq,head.digest,next,evidenceDigest,
      checked.result.publicationsChecked,checked.serialized);
   const written=this.db.prepare(`UPDATE v199_head SET sequence=?,digest=?
    WHERE id=1 AND sequence=? AND digest=?`)
    .run(nextSeq,next,head.sequence,head.digest);
   if(written.changes!==1)deny("conditional recovery archive update failed");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"DURABLE_RECOVERY_RECEIPTS_ONLY",
    sequence:nextSeq,digest:next,publicationsChecked:checked.result.publicationsChecked,
    receiptsChecked:checked.result.receiptsChecked});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
 audit(externallyAuthenticatedHead){
  digest(externallyAuthenticatedHead);
  this.db.exec("BEGIN");
  try{
   const integrity=this.db.prepare("PRAGMA integrity_check").all();
   if(integrity.length!==1||integrity[0].integrity_check!=="ok"){
    deny("SQLite recovery archive integrity check failed");
   }
   const heads=this.db.prepare("SELECT * FROM v199_head").all();
   if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==this.archiveId){
    deny("recovery archive identity or head cardinality mismatch");
   }
   if(heads[0].digest!==externallyAuthenticatedHead){
    deny("external recovery archive head mismatch");
   }
   const rows=this.db.prepare("SELECT * FROM v199_snapshots ORDER BY sequence").all();
   if(rows.length!==heads[0].sequence)deny("missing or surplus recovered receipt snapshots");
   let prior=this.genesisDigest,previous=null,publications=0,receipts=0;
   for(let i=0;i<rows.length;i++){
    const row=rows[i];
    if(row.sequence!==i+1||row.previous_digest!==prior||
     typeof row.evidence_json!=="string"||
     hash(Buffer.from(row.evidence_json,"utf8"))!==row.evidence_digest||
     entryDigest(row.sequence,prior,row.evidence_digest,row.publications_count)!==row.digest){
     deny("recovery archive chain or evidence corrupted");
    }
    let data;try{data=JSON.parse(row.evidence_json);}catch{deny("unreadable recovered evidence");}
    const verified=validatedEvidence(data);
    if(verified.serialized!==row.evidence_json||
     verified.parsed.archiveId!==this.archiveId||
     verified.result.publicationsChecked!==row.publications_count){
     deny("persisted recovery evidence inconsistent");
    }
    if(previous)strictExtension(previous,verified.parsed);
    previous=verified.parsed;
    prior=row.digest;publications=verified.result.publicationsChecked;
    receipts=verified.result.receiptsChecked;
   }
   if(prior!==heads[0].digest)deny("recovery archive head/chain mismatch");
   this.db.exec("COMMIT");
   return Object.freeze({verdict:"EXTERNAL_RECOVERY_RECEIPT_AUDIT_ONLY",
    sequence:rows.length,digest:prior,snapshotsChecked:rows.length,
    publicationsChecked:publications,receiptsChecked:receipts});
  }catch(error){this.db.exec("ROLLBACK");throw error;}
 }
}
module.exports={DOMAIN,genesis,entryDigest,DurableRecoveryReceiptArchive};
