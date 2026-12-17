"use strict";
const {createHash}=require("node:crypto");
const {verifyRotatedArchiveHandoff,rosterGenesis,transitionDigest}=
 require("./v216-historical-durable-receipt-witness-succession");
const {checkpointDigest}=require("./v215-independent-durable-receipt-checkpoint-handoff");
const DOMAIN="PALACO-INDUSTRIE/v217/historical-witness-split-view-quarantine/1";
const HEX=/^[0-9a-f]{64}$/;
function deny(s){throw new Error("DENY: "+s);}
function hash(x){return createHash("sha256").update(x).digest("hex");}
function digest(x){if(typeof x!=="string"||!HEX.test(x))deny("invalid independent split-view anchor");}
function exact(x,names){
 if(x===null||typeof x!=="object"||Array.isArray(x)||
  (Object.getPrototypeOf(x)!==Object.prototype&&Object.getPrototypeOf(x)!==null)||
  Object.keys(x).sort().join(",")!==names.slice().sort().join(","))deny("invalid split-view evidence shape");
 for(const n of names){
  const d=Object.getOwnPropertyDescriptor(x,n);
  if(!d||!Object.prototype.hasOwnProperty.call(d,"value"))deny("split-view accessors forbidden");
 }
}
const FIELDS=["filename","archiveId","forensicFile","recoveryFile","handoffs","history",
 "initialPins","externalRosterTip","externalCheckpointTip","externalArchiveHead"];
function verifyView(view){
 exact(view,FIELDS);
 return verifyRotatedArchiveHandoff(view.filename,view.archiveId,view.forensicFile,
  view.recoveryFile,view.handoffs,view.history,view.initialPins,
  view.externalRosterTip,view.externalCheckpointTip,view.externalArchiveHead);
}
function rosterLineage(view){
 const result=[rosterGenesis(view.archiveId,view.initialPins)];
 for(const event of view.history.transitions)result.push(transitionDigest(event));
 return result;
}
function checkpointLineage(view){
 return view.handoffs.map(h=>checkpointDigest(h.checkpoint));
}
function firstConflict(a,b){
 for(let i=0;i<Math.min(a.length,b.length);i++){
  if(a[i]!==b[i])return i;
 }
 return null;
}
function canonicalPair(a,b){
 digest(a);digest(b);
 return [a,b].sort();
}
/**
 * Both views must pass full v216->v214 verification independently.
 * The view's anchor MUST come from a separately authenticated source.
 * Comparing two snapshots from one DB does not establish independence.
 * A prefix extension is not, by itself, equivocation. Same archive ID
 * with different roots, rotations, or checkpoints at shared positions is.
 */
function detectHistoricalWitnessSplitView(left,right){
 const a=verifyView(left),b=verifyView(right);
 if(left.archiveId!==right.archiveId)deny("split-view archive identity mismatch");
 const roots=firstConflict(rosterLineage(left),rosterLineage(right));
 const checkpoints=firstConflict(checkpointLineage(left),checkpointLineage(right));
 const conflict=roots!==null||checkpoints!==null;
 const [firstRoster,secondRoster]=canonicalPair(a.rosterDigest,b.rosterDigest);
 const [firstCheckpoint,secondCheckpoint]=canonicalPair(a.checkpointDigest,b.checkpointDigest);
 const incidentDigest=hash(JSON.stringify([DOMAIN,"INCIDENT",left.archiveId,
  roots,checkpoints,firstRoster,secondRoster,firstCheckpoint,secondCheckpoint]));
 return Object.freeze({verdict:conflict?
  "HISTORICAL_WITNESS_SPLIT_VIEW_QUARANTINED":"NO_HISTORICAL_WITNESS_CONFLICT_ONLY",
  archiveId:left.archiveId,divergentRosterEpoch:roots,
  divergentCheckpointSequence:checkpoints===null?null:checkpoints+1,
  leftRosterTip:a.rosterDigest,rightRosterTip:b.rosterDigest,
  leftCheckpointTip:a.checkpointDigest,rightCheckpointTip:b.checkpointDigest,
  leftArchiveHead:a.archiveDigest,rightArchiveHead:b.archiveDigest,
  incidentDigest,authorization:"DENY",releaseAllowed:false});
}
module.exports={DOMAIN,verifyView,detectHistoricalWitnessSplitView};
