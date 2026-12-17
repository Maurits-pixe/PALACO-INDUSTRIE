"use strict";

const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {verifyTransparencyHandoff}=require("./v194-independent-transparency-receipts");

const DOMAIN="PALACO-INDUSTRIE/v195/durable-transparency-archive/1";
const ID=/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const HEX=/^[0-9a-f]{64}$/;
function deny(reason){throw new Error("DENY: "+reason);}
function hash(value){return createHash("sha256").update(value).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid external archive anchor");}
function genesis(archiveId){
  if(typeof archiveId!=="string"||!ID.test(archiveId))deny("invalid archive identity");
  return hash(Buffer.from(JSON.stringify([DOMAIN,"GENESIS",archiveId]),"utf8"));
}
function entryDigest(sequence,prior,archiveHash,publicationCount){
  if(!Number.isSafeInteger(sequence)||sequence<1||!Number.isSafeInteger(publicationCount)||
    publicationCount<1)deny("invalid archive sequence");
  digest(prior);digest(archiveHash);
  return hash(Buffer.from(JSON.stringify([DOMAIN,"ARCHIVE",sequence,prior,archiveHash,
    publicationCount]),"utf8"));
}
function filePath(filename){
  if(typeof filename!=="string"||!path.isAbsolute(filename))deny("absolute database path required");
  const dir=path.dirname(filename);
  if(fs.realpathSync.native(dir)!==dir)deny("noncanonical database directory");
  if(!fs.lstatSync(dir).isDirectory()||fs.lstatSync(dir).isSymbolicLink()){
    deny("unsafe archive parent directory");
  }
  try{
    const stat=fs.lstatSync(filename);
    if(!stat.isFile()||stat.isSymbolicLink())deny("unsafe archive file");
  }catch(e){if(e.code!=="ENOENT")throw e;}
  return filename;
}
function canonicalArchive(inputs){
  // Freeze input content by encoding and parsing before any signature check.
  // This prototype accepts plain parsed JSON evidence only; no Proxy defense.
  let serialized;
  try{serialized=JSON.stringify(inputs);}catch{deny("unserializable evidence");}
  if(typeof serialized!=="string"||Buffer.byteLength(serialized,"utf8")>4000000){
    deny("oversized or invalid evidence");
  }
  const parsed=JSON.parse(serialized);
  if(!parsed||typeof parsed!=="object"||Object.keys(parsed).sort().join(",")!==
    ["bundle","history","registryId","initialPins","rosterTip","checkpointTip","receivers"].sort().join(",")){
    deny("invalid archive evidence fields");
  }
  const result=verifyTransparencyHandoff(parsed.bundle,parsed.history,parsed.registryId,
    parsed.initialPins,parsed.rosterTip,parsed.checkpointTip,parsed.receivers);
  return {serialized,parsed,result};
}
function ensureExtension(previous,current){
  // Each persisted snapshot is a complete, validated v194 history. Require
  // strict extension of every receipt chain and immutable old publications.
  const a=previous.bundle,b=current.bundle;
  if(current.registryId!==previous.registryId)deny("registry identity changed");
  if(JSON.stringify(previous.initialPins)!==JSON.stringify(current.initialPins)){
    deny("initial historical roster changed");
  }
  if(JSON.stringify(previous.history)!==JSON.stringify(current.history)||
     previous.rosterTip!==current.rosterTip)deny("historical roster replaced");
  if(!Array.isArray(b.publications)||b.publications.length<=a.publications.length){
    deny("non-incremental publication snapshot");
  }
  for(let i=0;i<a.publications.length;i++){
    if(JSON.stringify(a.publications[i])!==JSON.stringify(b.publications[i])){
      deny("historical publication rewritten");
    }
  }
  if(!Array.isArray(a.receiverLedgers)||!Array.isArray(b.receiverLedgers))deny("receiver ledgers missing");
  const oldLedgers=new Map(a.receiverLedgers.map(l=>[l.receiverId,l]));
  for(const ledger of b.receiverLedgers){
    const old=oldLedgers.get(ledger.receiverId);
    if(!old||ledger.receipts.length<=old.receipts.length)deny("historical receiver missing or not advanced");
    for(let i=0;i<old.receipts.length;i++){
      if(JSON.stringify(old.receipts[i])!==JSON.stringify(ledger.receipts[i])){
        deny("historical signed receiver receipt rewritten");
      }
    }
  }
  if(b.receiverLedgers.length!==oldLedgers.size)deny("receiver roster changed");
  const oldPins=new Map(previous.receivers.map(p=>[p.id,p]));
  for(const pin of current.receivers){
    const old=oldPins.get(pin.id);
    if(!old||old.publicKeyPem!==pin.publicKeyPem)deny("receiver public-key substitution");
  }
}
class DurableTransparencyArchive {
  constructor(filename,archiveId){
    this.archiveId=archiveId;
    this.genesisDigest=genesis(archiveId);
    this.db=new DatabaseSync(filePath(filename),{timeout:3000});
    try{
      this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;");
      this.db.exec(`
        CREATE TABLE IF NOT EXISTS v195_head (
          id INTEGER PRIMARY KEY CHECK(id=1),archive_id TEXT NOT NULL,
          sequence INTEGER NOT NULL CHECK(sequence>=0),digest TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS v195_snapshots (
          sequence INTEGER PRIMARY KEY CHECK(sequence>0),
          previous_digest TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,
          archive_hash TEXT NOT NULL UNIQUE,
          publication_count INTEGER NOT NULL CHECK(publication_count>0),
          archive_json TEXT NOT NULL
        );
      `);
    }catch(error){this.db.close();throw error;}
  }
  close(){this.db.close();}
  head(){
    const row=this.db.prepare("SELECT * FROM v195_head WHERE id=1").get();
    if(!row)return null;
    if(row.archive_id!==this.archiveId||!Number.isSafeInteger(row.sequence)||
       row.sequence<0||typeof row.digest!=="string"||!HEX.test(row.digest)){
      deny("invalid persisted archive head");
    }
    return Object.freeze({sequence:row.sequence,digest:row.digest});
  }
  bootstrap(authenticatedGenesisDigest){
    digest(authenticatedGenesisDigest);
    if(authenticatedGenesisDigest!==this.genesisDigest)deny("external genesis anchor mismatch");
    this.db.exec("BEGIN IMMEDIATE");
    try{
      if(this.db.prepare("SELECT COUNT(*) AS n FROM v195_head").get().n!==0||
        this.db.prepare("SELECT COUNT(*) AS n FROM v195_snapshots").get().n!==0){
        deny("archive already initialized or contains orphaned records");
      }
      this.db.prepare("INSERT INTO v195_head(id,archive_id,sequence,digest) VALUES(1,?,?,?)")
        .run(this.archiveId,0,this.genesisDigest);
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"TRANSPARENCY_ARCHIVE_INITIALIZED_ONLY",digest:this.genesisDigest});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  append(inputs,authenticatedPreviousHead){
    digest(authenticatedPreviousHead);
    const checked=canonicalArchive(inputs);
    this.db.exec("BEGIN IMMEDIATE");
    try{
      const head=this.head();
      if(!head||head.digest!==authenticatedPreviousHead)deny("stale or unauthenticated archive head");
      if(head.sequence===Number.MAX_SAFE_INTEGER)deny("archive sequence exhausted");
      if(head.sequence>0){
        const prior=this.db.prepare("SELECT archive_json FROM v195_snapshots WHERE sequence=?")
          .get(head.sequence);
        if(!prior)deny("missing previous transparency snapshot");
        ensureExtension(JSON.parse(prior.archive_json),checked.parsed);
      }
      const sequence=head.sequence+1;
      const archiveHash=hash(Buffer.from(checked.serialized,"utf8"));
      const next=entryDigest(sequence,head.digest,archiveHash,checked.result.publicationsChecked);
      this.db.prepare(`INSERT INTO v195_snapshots
        (sequence,previous_digest,digest,archive_hash,publication_count,archive_json)
        VALUES(?,?,?,?,?,?)`).run(sequence,head.digest,next,archiveHash,
        checked.result.publicationsChecked,checked.serialized);
      const updated=this.db.prepare(`UPDATE v195_head SET sequence=?,digest=?
        WHERE id=1 AND sequence=? AND digest=?`)
        .run(sequence,next,head.sequence,head.digest);
      if(updated.changes!==1)deny("conditional archive update failed");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"DURABLE_TRANSPARENCY_SNAPSHOT_ONLY",
        sequence,digest:next,publicationsChecked:checked.result.publicationsChecked,
        receiptsChecked:checked.result.receiptsChecked});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
  audit(authenticatedHeadDigest){
    digest(authenticatedHeadDigest);
    this.db.exec("BEGIN");
    try{
      const integrity=this.db.prepare("PRAGMA integrity_check").all();
      if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite integrity check failed");
      const heads=this.db.prepare("SELECT * FROM v195_head").all();
      if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==this.archiveId){
        deny("archive identity or head cardinality mismatch");
      }
      if(heads[0].digest!==authenticatedHeadDigest)deny("external archive end anchor mismatch");
      const rows=this.db.prepare("SELECT * FROM v195_snapshots ORDER BY sequence").all();
      if(rows.length!==heads[0].sequence)deny("missing or surplus snapshots");
      let previous=this.genesisDigest,last=null,publicationCount=0,receiptCount=0;
      for(let i=0;i<rows.length;i++){
        const row=rows[i];
        if(row.sequence!==i+1||row.previous_digest!==previous||
          typeof row.archive_json!=="string"||hash(Buffer.from(row.archive_json,"utf8"))!==row.archive_hash||
          entryDigest(row.sequence,previous,row.archive_hash,row.publication_count)!==row.digest){
          deny("transparency snapshot chain corrupted");
        }
        let stored;try{stored=JSON.parse(row.archive_json);}catch{deny("unreadable archive evidence");}
        const checked=canonicalArchive(stored);
        if(checked.serialized!==row.archive_json||
           checked.result.publicationsChecked!==row.publication_count){
          deny("stored archive evidence changed");
        }
        if(last)ensureExtension(last,checked.parsed);
        last=checked.parsed;
        previous=row.digest;
        publicationCount=checked.result.publicationsChecked;
        receiptCount=checked.result.receiptsChecked;
      }
      if(previous!==heads[0].digest)deny("archive head/chain mismatch");
      this.db.exec("COMMIT");
      return Object.freeze({verdict:"INDEPENDENT_TRANSPARENCY_AUDIT_ONLY",
        sequence:rows.length,digest:previous,snapshotsChecked:rows.length,
        publicationsChecked:publicationCount,receiptsChecked:receiptCount});
    }catch(error){this.db.exec("ROLLBACK");throw error;}
  }
}
module.exports={DOMAIN,genesis,entryDigest,DurableTransparencyArchive};
