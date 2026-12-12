"use strict";
const {DatabaseSync}=require("node:sqlite");
const {createHash}=require("node:crypto");
const fs=require("node:fs"),path=require("node:path");
const {genesis,entryDigest}=require("./v217-durable-split-view-incident-register");
const {detectHistoricalWitnessSplitView}=require("./v217-historical-witness-split-view-quarantine");
const {verifyCheckpointChain}=require("./v218-independent-incident-checkpoint-attestation");
function deny(s){throw new Error("DENY: "+s);}
function hash(s){return createHash("sha256").update(s,"utf8").digest("hex");}
function safeFile(f){
 if(typeof f!=="string"||!path.isAbsolute(f))deny("absolute archive path required");
 const st=fs.lstatSync(f);
 if(!st.isFile()||st.isSymbolicLink()||fs.realpathSync.native(f)!==f)deny("unsafe archive path");
 return f;
}
// Pins and anchors must be authenticated independently by the caller.
// This proves consistency of local evidence, not actual external custody.
function replayHistoricalIncidentCheckpoints(filename,archiveId,checkpoints,pins,externalTip,externalHead,externalCount,forbidden){
 const signed=verifyCheckpointChain(checkpoints,archiveId,pins,externalTip,externalHead,externalCount,forbidden);
 if(externalCount>10000)deny("incident replay limit exceeded");
 const expected=new Map(checkpoints.map(cp=>[cp.record.incidentCount,cp.record.incidentHead]));
 const db=new DatabaseSync(safeFile(filename),{readOnly:true,timeout:3000});
 let begun=false;
 try{
 db.exec("PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN");begun=true;
 const integrity=db.prepare("PRAGMA integrity_check").all();
 if(integrity.length!==1||integrity[0].integrity_check!=="ok")deny("SQLite integrity failure");
 const heads=db.prepare("SELECT id,archive_id,sequence,digest FROM v217_head LIMIT 2").all();
 if(heads.length!==1||heads[0].id!==1||heads[0].archive_id!==archiveId||heads[0].sequence!==externalCount||heads[0].digest!==externalHead)deny("archive header mismatch");
 let prior=genesis(archiveId),count=0,matched=0;
 const seen=new Set(),seenEvidence=new Set();
 function compare(){if(expected.has(count)){if(expected.get(count)!==prior)deny("historical checkpoint head mismatch");matched++;}}
 compare();
 for(const row of db.prepare("SELECT sequence,previous_digest,digest,evidence_digest,incident_digest,evidence_json FROM v217_incidents ORDER BY sequence").iterate()){
 count++;
 if(count>externalCount||row.sequence!==count||row.previous_digest!==prior)deny("incident sequence or predecessor mismatch");
 if(typeof row.evidence_json!=="string"||Buffer.byteLength(row.evidence_json,"utf8")>8000000||hash(row.evidence_json)!==row.evidence_digest)deny("incident evidence digest mismatch");
 if(seen.has(row.incident_digest)||seenEvidence.has(row.evidence_digest))deny("incident replay");
 let raw;try{raw=JSON.parse(row.evidence_json);}catch{deny("invalid incident JSON");}
 if(!raw||typeof raw!=="object"||Array.isArray(raw)||Object.keys(raw).sort().join(",")!=="left,right"||JSON.stringify(raw)!==row.evidence_json)deny("invalid incident evidence shape");
 const proof=detectHistoricalWitnessSplitView(raw.left,raw.right);
 if(proof.archiveId!==archiveId||proof.verdict!=="HISTORICAL_WITNESS_SPLIT_VIEW_QUARANTINED"||proof.authorization!=="DENY"||proof.releaseAllowed!==false||proof.incidentDigest!==row.incident_digest)deny("incident proof mismatch");
 const next=entryDigest(count,prior,row.evidence_digest,row.incident_digest);
 if(next!==row.digest)deny("incident chain digest mismatch");
 seen.add(row.incident_digest);seenEvidence.add(row.evidence_digest);prior=next;compare();
 }
 if(count!==externalCount||prior!==externalHead||matched!==signed.checkpointsChecked)deny("historical replay incomplete");
 db.exec("COMMIT");begun=false;
 return Object.freeze({...signed,verdict:"READ_ONLY_HISTORICAL_INCIDENT_CHECKPOINT_REPLAY_ONLY",incidentsChecked:count,checkpointsReplayed:matched,authorization:"DENY",releaseAllowed:false});
 }finally{try{if(begun)db.exec("ROLLBACK");}finally{db.close();}}
}
module.exports={replayHistoricalIncidentCheckpoints};
