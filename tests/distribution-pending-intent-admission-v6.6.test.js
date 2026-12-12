'use strict';
const test=require('node:test'),assert=require('node:assert/strict');
const {generateKeyPairSync,sign}=require('node:crypto');
const {ZERO,nextDigest}=require('../distribution/pending-intent-continuity-v6.5');
const {HANDOFF,handoffBytes,handoffDigest}=
 require('../distribution/signed-audit-checkpoint-transfer-v6.3');
const {INTENTS}=require('../distribution/audit-transfer-pending-v6.4');
const {VERSION,SELECT,INSERT,entryDigest,admissionBytes,receiptDigest,
 createPendingAdmissionReceiptWriter,createPendingAdmissionContinuityVerifier}=
 require('../distribution/pending-intent-admission-v6.6');
function fixture(){
 const namespace='palaco.v66ci';
 const keys=[generateKeyPairSync('ed25519'),generateKeyPairSync('ed25519')];
 const senderRoot={identityId:'audit-issuer',keyId:'issuer-key',
  enabled:true,revoked:false,
  publicKeyPem:keys[0].publicKey.export({type:'spki',format:'pem'})};
 const witnessRoot={witnessId:'independent-witness',keyId:'witness-key',
  enabled:true,revoked:false,
  publicKeyPem:keys[1].publicKey.export({type:'spki',format:'pem'})};
 const intents=[],rows=[];
 let prev=ZERO,prevReceipt=ZERO;
 for(let i=0;i<3;i++){
  const h={schemaVersion:HANDOFF,namespace,sequence:i+1,
   digest:(i+1).toString(16).repeat(64),
   previousCheckpointSequence:i,previousCheckpointDigest:i?
    i.toString(16).repeat(64):ZERO,
   senderId:'audit-issuer',recipientId:'external-custodian',
   nonce:'nonce-000'+i,issuedAtMs:1000+i*100,
   expiresAtMs:5000+i*100,authorization:'DENY',go13:'HOLD',
   purpose:'AUDIT_CHECKPOINT_ONLY'};
  const s={algorithm:'Ed25519',keyId:'issuer-key',
   signature:sign(null,handoffBytes(h),keys[0].privateKey).toString('base64')};
  const intent={namespace,sequence:String(i+1),digest:h.digest,
   handoff_digest:handoffDigest(h),nonce:h.nonce,
   issued_at_ms:String(h.issuedAtMs),due_at_ms:String(2000+i*100),
   handoff:h,sender_signature:s};
  intents.push(intent);
  const chain=nextDigest(prev,intent),entry=entryDigest(intent);
  const a={schemaVersion:VERSION,namespace,ordinal:i+1,
   intentSequence:i+1,intentEntryDigest:entry,intentChainDigest:chain,
   previousReceiptDigest:prevReceipt,witnessId:'independent-witness',
   observedAtMs:1500+i*100,authorization:'DENY',go13:'HOLD',
   purpose:'INDEPENDENT_INTENT_ADMISSION_NO_AUTHORITY'};
  const sig=sign(null,admissionBytes(a),keys[1].privateKey).toString('base64');
  const hash=receiptDigest(a,'witness-key',sig);
  rows.push({namespace,ordinal:String(i+1),intent_sequence:String(i+1),
   intent_entry_digest:entry,intent_chain_digest:chain,
   previous_receipt_digest:prevReceipt,witness_id:a.witnessId,
   key_id:'witness-key',observed_at_ms:String(a.observedAtMs),
   signature:sig,receipt_digest:hash,statement:a});
  prev=chain;prevReceipt=hash;
 }
 const verify=(intentRows=intents,receiptRows=rows,mods={})=>
  createPendingAdmissionContinuityVerifier({
   namespace,intentQuery:async()=>({rowCount:intentRows.length,rows:intentRows}),
   admissionQuery:async()=>({rowCount:receiptRows.length,rows:receiptRows}),
   senderRootProvider:async()=>({senderRoot}),
   witnessRootProvider:async()=>witnessRoot,
   pinnedAdmissionProvider:async()=>({ordinal:1,digest:rows[0].receipt_digest}),
   ...mods
  });
 return {namespace,keys,rows,intents,verify,witnessRoot,senderRoot};
}
test('every intent has independently signed contiguous admission and DENY HOLD',async()=>{
 const f=fixture(),out=await f.verify().inspect();
 assert.equal(out.readiness,'ALL_PENDING_INTENTS_ADMITTED_AND_WITNESSED_NON_AUTHORIZING');
 assert.equal(out.count,3);assert.equal(out.authorization,'DENY');
 assert.equal(out.go13,'HOLD');assert.equal(out.mayPublish,false);
});
test('missing, extra, swapped and duplicated admission are blocked',async()=>{
 const f=fixture();
 for(const rows of [
  f.rows.slice(0,2),[f.rows[0],f.rows[2]],
  [f.rows[1],f.rows[0],f.rows[2]],
  [...f.rows,f.rows[2]],
  [f.rows[0],f.rows[1],f.rows[1]]
 ])assert.equal((await f.verify(f.intents,rows).inspect()).readiness,'BLOCKED');
});
test('tampered signers, hashes, and independent pin invalidate admission',async()=>{
 const f=fixture();
 for(const change of [
  a=>{a[1].signature='A'.repeat(86)+'==';},
  a=>{a[2].intent_chain_digest='e'.repeat(64);},
  a=>{a[1].previous_receipt_digest=ZERO;},
  a=>{a[0].receipt_digest='f'.repeat(64);}
 ]){
  const rows=structuredClone(f.rows);change(rows);
  assert.equal((await f.verify(f.intents,rows).inspect()).readiness,'BLOCKED');
 }
 assert.equal((await f.verify(undefined,undefined,{
  pinnedAdmissionProvider:async()=>({ordinal:1,digest:'f'.repeat(64)})
 }).inspect()).readiness,'BLOCKED');
});
test('malicious replacement of entire signed history fails independently pinned prefix',async()=>{
 const f=fixture();
 const replaced=structuredClone(f.intents);
 replaced[0].due_at_ms='1999';
 assert.equal((await f.verify(replaced).inspect()).readiness,'BLOCKED');
});
test('writer validates independent Ed25519 proof before INSERT and rejects invalid receipt',async()=>{
 const f=fixture(),calls=[];
 const writer=createPendingAdmissionReceiptWriter({
  namespace:f.namespace,
  query:async q=>{calls.push(q);return {
   rowCount:1,rows:[{ordinal:'1',receipt_digest:f.rows[0].receipt_digest}]
  };},
  rootProvider:async()=>f.witnessRoot
 });
 const row=f.rows[0];
 assert.equal((await writer.store(row.statement,row.key_id,row.signature)).readiness,
  'PENDING_ADMISSION_RECEIPT_STORED_NON_AUTHORIZING');
 assert.equal(calls[0].text,INSERT);
 assert.equal(calls.length,1);
 assert.equal((await writer.store(row.statement,row.key_id,
  'A'.repeat(86)+'==')).readiness,'BLOCKED');
 assert.equal(calls.length,1);
 assert.equal(typeof writer.publish,'undefined');
});
test('revocation, abort, missing independent root and source outage fail closed',async()=>{
 const f=fixture();
 for(const mods of [
  {witnessRootProvider:async()=>({...f.witnessRoot,revoked:true})},
  {senderRootProvider:async()=>({senderRoot:{...f.senderRoot,revoked:true}})},
  {admissionQuery:async()=>{throw Error('offline');}},
  {pinnedAdmissionProvider:async()=>null}
 ])assert.equal((await f.verify(undefined,undefined,mods).inspect()).readiness,
  'BLOCKED');
 const abort=new AbortController();abort.abort();
 assert.equal((await f.verify().inspect(abort.signal)).readiness,'BLOCKED');
 assert.throws(()=>createPendingAdmissionContinuityVerifier({
  namespace:f.namespace,intentQuery:async()=>({}),
  admissionQuery:async()=>({})
 }),TypeError);
});
