'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const archive=require('../distribution/constitutional-authority-archive-succession-v11.5');
const {intentDigest}=require('../distribution/constitutional-authority-archive-commit-recovery-v12.6');
const {intentBytes,signedIntentDigest,receiptBytes}=require('../distribution/constitutional-authority-archive-recovery-receipts-v12.7');
const {receiptDigest}=require('../distribution/constitutional-authority-archive-recovery-gateway-v13.0');
const {snapshot}=require('../distribution/constitutional-authority-archive-recovery-anchor-v13.2');
const succession=require('../distribution/constitutional-authority-archive-recovery-succession-v13.3');
const {createIntegratedRecoveryRegistryAuditor}=require('../distribution/constitutional-authority-archive-recovery-integrated-v13.4');
const databaseId='db.recovery',registryId='palaco.recovery';
const key=(identityId)=>{const pair=generateKeyPairSync('ed25519');return {privateKey:pair.privateKey,root:{identityId,keyId:identityId+'-key',enabled:true,revoked:false,publicKeyPem:pair.publicKey.export({type:'spki',format:'pem'})}};};
const signed=(bytes,k)=>sign(null,bytes,k.privateKey).toString('base64');
const witness=(p,protocol,k)=>{const w={identityId:k.root.identityId,keyId:k.root.keyId};return {...w,signature:signed(protocol.witnessBytes(p,w),k)};};
const time='2026-01-01T00:00:00.000000Z';
function fixture(){
 const a=key('archive-a'),b=key('archive-b'),custodian=key('custodian'),oa=key('observer-a'),ob=key('observer-b'),sa=key('successor-a'),sb=key('successor-b');
 const p={databaseId,registryId,revision:1,previousDigest:archive.ZERO,archiveDigest:'1'.repeat(64),count:0,consumed:0,checkpointRevision:1,checkpointHead:'2'.repeat(64)};
 p.witnesses=[witness(p,archive,a),witness(p,archive,b)];
 const envelope=attempt=>{const e={checkpoint:structuredClone(p),attemptId:attempt.repeat(64),intentDigest:intentDigest(p),custodianId:custodian.root.identityId,keyId:custodian.root.keyId};e.signature=signed(intentBytes(e),custodian);return e;};
 const row=e=>{const d=signedIntentDigest(e);return {signed_intent_digest:d,intent_key:d,attempt_id:e.attemptId,intent_digest:e.intentDigest,database_id:databaseId,registry_id:registryId,revision:'1',envelope:e,intent_recorded_at:time,challenge:null,challenge_key:null,challenge_intent:null,observed_revision:null,observed_head_digest:null,challenge_issued_at:null,challenge_expires_at:null,valid_window:null,receipt_key:null,receipt_intent:null,receipt_digest:null,receipts:null,receipt_recorded_at:null,within_window:null};};
 const initial=row(envelope('a'));
 const challenge={...structuredClone(initial),challenge:'b'.repeat(64),challenge_key:'b'.repeat(64),challenge_intent:initial.intent_key,observed_revision:'2',observed_head_digest:'c'.repeat(64),challenge_issued_at:'2026-01-01T00:00:01.000000Z',challenge_expires_at:'2026-01-01T00:10:01.000000Z',valid_window:true};
 const receipts=[oa,ob].map(k=>{const r={databaseId,registryId,revision:1,entryDigest:archive.entryDigest(p),intentDigest:initial.intent_digest,signedIntentDigest:initial.intent_key,challenge:challenge.challenge,observedRevision:2,observedHeadDigest:challenge.observed_head_digest,observerId:k.root.identityId,keyId:k.root.keyId,status:'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW'};r.signature=signed(receiptBytes(r),k);return r;});
 const consumed={...structuredClone(challenge),receipt_key:challenge.challenge,receipt_intent:initial.intent_key,receipt_digest:receiptDigest(receipts),receipts,receipt_recorded_at:'2026-01-01T00:00:02.000000Z',within_window:true};
 const snapshots=[[initial],[challenge],[consumed]];
 function chain(ss,signers=[sa,sb]){
  let prev=succession.ZERO;
  return ss.map((rows,i)=>{const s=snapshot(rows),p={databaseId,registryId,revision:i+1,previousDigest:prev,snapshotDigest:s.digest,count:s.count,intents:s.intents,challenges:s.challenges,consumed:s.consumed};p.witnesses=signers.map(k=>witness(p,succession,k));prev=succession.entryDigest(p);return p;});
 }
 const entries=chain(snapshots);
 const anchorFor=es=>({databaseId,registryId,revision:es.length,digest:succession.entryDigest(es.at(-1))});
 const roots=[sa.root,sb.root];
 const adapters={databaseId,registryId,readQuery:async()=>({rows:snapshots.at(-1),rowCount:snapshots.at(-1).length}),historyProvider:async()=>entries,anchorProvider:async()=>anchorFor(entries),rootProvider:async q=>roots.find(r=>r.identityId===q.identityId),historicalSnapshotProvider:async q=>({rows:snapshots[q.revision-1],rowCount:snapshots[q.revision-1].length}),custodianRootProvider:async()=>custodian.root,observerRootProvider:async q=>[oa.root,ob.root].find(r=>r.identityId===q.identityId),historicalRecoveryAuditorProvider:async()=>({inspect:async()=>({status:'COMMIT_OBSERVED_PENDING_HUMAN_REVIEW',intentDigest:initial.intent_digest,revision:1,entryDigest:archive.entryDigest(p),observedRevision:2,observedHeadDigest:challenge.observed_head_digest})})};
 const inspect=mods=>createIntegratedRecoveryRegistryAuditor({...adapters,...mods}).inspect();
 const inspectChain=ss=>{const es=chain(ss);return inspect({historyProvider:async()=>es,anchorProvider:async()=>anchorFor(es),historicalSnapshotProvider:async q=>({rows:ss[q.revision-1],rowCount:ss[q.revision-1].length}),readQuery:async()=>({rows:ss.at(-1),rowCount:ss.at(-1).length})});};
 return {initial,challenge,consumed,snapshots,entries,anchorFor,inspect,inspectChain,row,envelope,roots,adapters,chain,sa,sb};
}
test('v13.5 valid intent -> pending challenge -> consumed receipt continuity',async()=>{
 const f=fixture(),r=await f.inspect();
 assert.equal(r.status,'INTEGRATED_RECOVERY_REGISTRY_INSPECTED_PENDING_HUMAN_REVIEW');assert.equal(r.revision,3);assert.equal(r.consumed,1);
 assert.equal(r.authorization,'DENY');assert.equal(r.go13,'HOLD');for(const k of Object.keys(r).filter(k=>k.startsWith('may')))assert.equal(r[k],false);
});
test('v13.5 validly signed same-count intent substitution is rejected',async()=>{
 const f=fixture(),r=await f.inspectChain([[f.initial],[f.row(f.envelope('d'))]]);
 assert.equal(r.status,'RECOVERY_HISTORICAL_RECORD_DIVERGENCE');
});
test('v13.5 signed timestamp rewrite fails historical preservation',async()=>{
 const f=fixture(),changed=structuredClone(f.initial);changed.intent_recorded_at='2026-01-01T00:00:00.000001Z';
 assert.equal((await f.inspectChain([[f.initial],[changed]])).status,'RECOVERY_HISTORICAL_RECORD_DIVERGENCE');
});
test('v13.5 signed challenge substitution with identical counts fails',async()=>{
 const f=fixture(),changed=structuredClone(f.challenge);changed.challenge=changed.challenge_key='d'.repeat(64);
 assert.equal((await f.inspectChain([[f.challenge],[changed]])).status,'RECOVERY_HISTORICAL_RECORD_DIVERGENCE');
});
test('v13.5 signed receipt timestamp rewrite fails preservation',async()=>{
 const f=fixture(),changed=structuredClone(f.consumed);changed.receipt_recorded_at='2026-01-01T00:00:02.000001Z';
 assert.equal((await f.inspectChain([[f.consumed],[changed]])).status,'RECOVERY_HISTORICAL_RECORD_DIVERGENCE');
});
test('v13.5 unanchored snapshot modification and deletion fail',async()=>{
 const f=fixture(),changed=structuredClone(f.consumed);changed.intent_recorded_at='2026-01-01T00:00:00.000001Z';
 for(const rows of [[changed],[]])assert.equal((await f.inspect({readQuery:async()=>({rows,rowCount:rows.length})})).status,'RECOVERY_SNAPSHOT_DIVERGENCE');
});
test('v13.5 rollback and external fork fail',async()=>{
 const f=fixture();
 assert.equal((await f.inspect({historyProvider:async()=>f.entries.slice(0,2)})).status,'RECOVERY_SUCCESSION_BLOCKED');
 assert.equal((await f.inspect({anchorProvider:async()=>({...f.anchorFor(f.entries),digest:'e'.repeat(64)})})).status,'RECOVERY_SUCCESSION_BLOCKED');
});
test('v13.5 forged and revoked succession witnesses fail',async()=>{
 const f=fixture(),es=structuredClone(f.entries);es[0].witnesses[0].signature='A'.repeat(86)+'==';
 assert.equal((await f.inspect({historyProvider:async()=>es})).status,'RECOVERY_SUCCESSION_BLOCKED');
 assert.equal((await f.inspect({rootProvider:async q=>({...f.roots.find(r=>r.identityId===q.identityId),revoked:true})})).status,'RECOVERY_SUCCESSION_BLOCKED');
});
test('v13.5 historical key replacement with valid signatures fails',async()=>{
 const f=fixture(),replacement=key(f.sa.root.identityId),es=structuredClone(f.entries);
 es[1].witnesses=[witness(es[1],succession,replacement),witness(es[1],succession,f.sb)];
 es[2].previousDigest=succession.entryDigest(es[1]);es[2].witnesses=[witness(es[2],succession,replacement),witness(es[2],succession,f.sb)];
 assert.equal((await f.inspect({historyProvider:async()=>es,anchorProvider:async()=>f.anchorFor(es),rootProvider:async q=>q.identityId===replacement.root.identityId&&q.revision>1?replacement.root:f.roots.find(r=>r.identityId===q.identityId)})).status,'RECOVERY_SUCCESSION_BLOCKED');
});
test('v13.5 valid checkpoint with forged recovery receipt fails forensic audit',async()=>{
 const f=fixture(),r=structuredClone(f.consumed);r.receipts[0].signature='A'.repeat(86)+'==';r.receipt_digest=receiptDigest(r.receipts);
 assert.equal((await f.inspectChain([[r]])).status,'RECOVERY_FORENSIC_VERIFICATION_BLOCKED');
});
test('v13.5 missing historical snapshot and unavailable anchor fail closed',async()=>{
 const f=fixture();
 assert.equal((await f.inspect({historicalSnapshotProvider:async()=>null})).status,'RECOVERY_CONTINUITY_UNTRUSTED');
 assert.equal((await f.inspect({anchorProvider:async()=>{throw Error('offline');}})).status,'RECOVERY_CONTINUITY_UNTRUSTED');
});
