'use strict';
// v7.8 bounded, read-only archive audit; no authorization or repair.
const {reverifyConsumption}=require('./consumption-proof-reverification-v7.6');
const HEX=/^[a-f0-9]{64}$/;
const MAX=10000;
const SELECT=`WITH keys AS (
 SELECT challenge FROM palaco_commit_challenge.issued
 UNION SELECT challenge FROM palaco_commit_challenge.consumed
 UNION SELECT challenge FROM palaco_commit_challenge.consumption_proofs
 UNION SELECT challenge FROM palaco_commit_challenge.forensic_dossiers
)
SELECT k.challenge,i.binding AS issued_binding,c.binding AS consumed_binding,
 p.challenge AS proof_challenge,p.binding AS proof_binding,p.checkpoint_digest,
 p.checkpoint_revision,p.proof_digest,d.challenge AS dossier_challenge,d.dossier
 FROM keys k LEFT JOIN palaco_commit_challenge.issued i USING(challenge)
 LEFT JOIN palaco_commit_challenge.consumed c USING(challenge)
 LEFT JOIN palaco_commit_challenge.consumption_proofs p USING(challenge)
 LEFT JOIN palaco_commit_challenge.forensic_dossiers d USING(challenge)
 ORDER BY k.challenge COLLATE "C" LIMIT 10001`;
const result=(status,checked=0,pending=0,findings=[])=>Object.freeze({
 status,checked,pending,findings:Object.freeze(findings),authorization:'DENY',go13:'HOLD',
 mayRetry:false,mayRestore:false,mayAdvance:false,mayPublish:false,mayInstall:false,
 maySynchronize:false,mayReconcile:false});
const hex=x=>typeof x==='string'&&HEX.test(x);
function createForensicArchiveAuditor({readQuery,trustProvider,registryId}={}){
 if(typeof readQuery!=='function'||typeof trustProvider!=='function'||typeof registryId!=='string'||!registryId)
 throw new TypeError('Read-only archive and independent trust required');
 return Object.freeze({async audit(signal){
  let checked=0,pending=0;const findings=[];
  try{
   if(signal?.aborted)return result('ARCHIVE_UNTRUSTED');
   const r=await readQuery({text:SELECT,values:[],signal});
   if(signal?.aborted||!Array.isArray(r?.rows)||r.rowCount!==r.rows.length||r.rows.length>MAX)
    return result('ARCHIVE_UNTRUSTED');
   let prior='';
   for(const row of r.rows){
    if(signal?.aborted)return result('ARCHIVE_UNTRUSTED',checked,pending);
    if(!row||!hex(row.challenge)||row.challenge<=prior)return result('ARCHIVE_UNTRUSTED',checked,pending);
    prior=row.challenge;
    if(!hex(row.issued_binding)){findings.push({challenge:prior,code:'ISSUANCE_MISSING_OR_INVALID'});continue;}
    if(row.consumed_binding===null){
     if([row.proof_challenge,row.proof_binding,row.checkpoint_digest,row.checkpoint_revision,row.proof_digest,row.dossier_challenge,row.dossier].some(v=>v!==null))
      findings.push({challenge:prior,code:'ORPHAN_EVIDENCE'});
     else pending++;
     continue;
    }
    if(row.consumed_binding!==row.issued_binding||row.proof_binding!==row.issued_binding||
      row.proof_challenge!==prior||row.dossier_challenge!==prior||!row.dossier){
     findings.push({challenge:prior,code:'ARCHIVE_LINK_MISMATCH'});continue;
    }
    // Copy evidence before awaiting trust lookup.
    const dossier=JSON.parse(JSON.stringify(row.dossier));
    const record={challenge:prior,binding:row.proof_binding,checkpoint_digest:row.checkpoint_digest,
     checkpoint_revision:row.checkpoint_revision,proof_digest:row.proof_digest};
    if(Buffer.byteLength(JSON.stringify(dossier))>4194304){findings.push({challenge:prior,code:'DOSSIER_OVERSIZED'});continue;}
    const trust=await trustProvider({registryId,namespace:dossier.expected?.namespace,revision:dossier.pin?.revision,signal});
    if(signal?.aborted)return result('ARCHIVE_UNTRUSTED',checked,pending);
    const v=reverifyConsumption({dossier,record,registryId,observerRoots:trust?.observerRoots,
      checkpointRoot:trust?.checkpointRoot,minimumRevision:trust?.minimumRevision});
    if(v.status!=='PROOF_REVERIFIED_PENDING_HUMAN_REVIEW')findings.push({challenge:prior,code:'CRYPTOGRAPHIC_PROOF_INVALID'});
    else checked++;
   }
   return result(findings.length?'ARCHIVE_DIVERGENCE':'ARCHIVE_INSPECTED_PENDING_HUMAN_REVIEW',checked,pending,findings.map(Object.freeze));
  }catch(_){return result('ARCHIVE_UNTRUSTED',checked,pending);}
 }});
}
module.exports={SELECT,createForensicArchiveAuditor};
