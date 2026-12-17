"use strict";
const {createHash}=require("node:crypto");
const attest=require("./v273-independent-historical-conflict-challenge-attestation");
const conflict=require("./v268-independent-historical-conflict-attestation");
const DOMAIN="PALACO-INDUSTRIE/v274/consolidated-evidence-integrity/1";
function deny(s){throw Error("DENY: "+s);}
function exact(x,fields){if(!x||Object.getPrototypeOf(x)!==Object.prototype||Reflect.ownKeys(x).length!==fields.length||fields.some(k=>{const d=Object.getOwnPropertyDescriptor(x,k);return !d||!("value" in d)||!d.enumerable;}))deny("invalid integration record");}
function hex(x){if(typeof x!=="string"||!/^[a-f0-9]{64}$/.test(x))deny("invalid digest");return x;}
function digest(x){return createHash("sha256").update(JSON.stringify(x)).digest("hex");}
// Separate read-only snapshots, never an atomic cross-database claim.
// A fixed custody bundle is required for this bounded integration profile.
function audit(input){
 exact(input,["conflictFile","challengeFile","policy","conflictHead","conflictCount","challengeHead","challengeCount","bundle","witnesses","witnessPin","chain","terminal"]);
 const x=structuredClone(input),b=x.bundle;
 if(typeof x.conflictFile!=="string"||typeof x.challengeFile!=="string"||x.conflictFile===x.challengeFile)deny("distinct registry paths required");
 for(const h of [x.policy,x.conflictHead,x.challengeHead,x.witnessPin,x.terminal])hex(h);
 if(!Number.isSafeInteger(x.conflictCount)||x.conflictCount<0||x.conflictCount>1000||!Number.isSafeInteger(x.challengeCount)||x.challengeCount<0||x.challengeCount>30000)deny("invalid integration counts");
 if(!b||!Array.isArray(b.chain)||!b.chain.length)deny("missing conflict checkpoint chain");
 const c=conflict.auditAttested(x.conflictFile,b.p,b.bundles,b.witnesses,b.witnessPin,x.policy,x.conflictHead,x.conflictCount,b.attestors,b.attestorPin,b.chain,b.checkpointTip);
 const a=attest.auditAttested(x.challengeFile,b.p,x.policy,x.challengeHead,x.challengeCount,[b],x.witnesses,x.witnessPin,x.chain,x.terminal);
 if(c.authorization!=="DENY"||a.authorization!=="DENY"||c.executionAllowed!==false||a.executionAllowed!==false||c.releaseAllowed!==false||a.releaseAllowed!==false||c.historicalPrefixesReverified!==true||a.historicalPrefixesReverified!==true||a.historicalResponsesReverified!==true||c.incidentsChecked!==x.conflictCount||a.eventsChecked!==x.challengeCount||a.historicalCustodyBundlesChecked!==1)deny("integration invariant failure");
 return Object.freeze({verdict:"ANCHORED_LOCAL_EVIDENCE_INTEGRITY_ONLY",reportDigest:digest([DOMAIN,x.policy,x.conflictHead,x.conflictCount,x.challengeHead,x.challengeCount,b.checkpointTip,b.receiptTip,x.witnessPin,x.terminal]),incidentsChecked:c.incidentsChecked,eventsChecked:a.eventsChecked,verifiedChallengesChecked:a.historicalVerifiedChallengesChecked,recoveryBlocked:c.recoveryBlocked||a.counts.ISSUED>0||a.counts.PENDING>0,atomicCrossRegistrySnapshot:false,externalAnchorIndependentlyAuthenticated:false,actualExternalRetentionVerified:false,historicalArtifactBytesReverified:false,historicalDeadlineIndependentlyVerified:false,authorization:"DENY",executionAllowed:false,releaseAllowed:false});
}
module.exports={DOMAIN,audit};
