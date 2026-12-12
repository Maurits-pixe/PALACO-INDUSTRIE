'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const {generateKeyPairSync,sign,createHash}=require('node:crypto');
const c=require('../security/v215-independent-durable-receipt-checkpoint-handoff');
const h=require('../security/v216-historical-durable-receipt-witness-succession');
const id='archive-test';
const digest=n=>n.repeat(64);
function witness(id){const {publicKey,privateKey}=generateKeyPairSync('ed25519');return {pin:{id,publicKeyPem:publicKey.export({type:'spki',format:'pem'}).toString()},privateKey};}
const pins=ws=>ws.map(w=>w.pin);
const signs=(ws,bytes)=>ws.map(w=>({witnessId:w.pin.id,signature:sign(null,bytes,w.privateKey).toString('base64')}));
function cp(ws,sequence,prior){const record={domain:c.DOMAIN,archiveId:id,sequence,archiveDigest:digest('a'),previousCheckpointDigest:prior,evidenceDigest:digest('b'),externalReceiptTip:digest('c'),receiptsChecked:1,signaturesChecked:2};return {record,signatures:signs(ws,c.checkpointPayload(record))};}
function fixture(){const old=[witness('old-a'),witness('old-b')],next=[witness('new-a'),witness('new-b')];const initial=pins(old),gen=h.rosterGenesis(id,initial);const event={epoch:1,previousRosterDigest:gen,newWitnesses:pins(next),signatures:signs([...old,...next],h.transitionPayload(id,1,gen,pins(next)))};const history={domain:h.DOMAIN,transitions:[event]};const first=cp(old,1,c.checkpointGenesis(id)),second=cp(next,2,c.checkpointDigest(first));return {old,next,initial,gen,event,history,first,second,tip:h.transitionDigest(event)};}
test('genuine two-witness checkpoint accepted',()=>{const f=fixture();assert.equal(c.verifyCheckpointChain([f.first],id,f.initial,c.checkpointDigest(f.first)).checkpointsChecked,1);});
test('modified signed payload rejected even with recomputed tip',()=>{const f=fixture();f.first.record.evidenceDigest=digest('d');assert.throws(()=>c.verifyCheckpointChain([f.first],id,f.initial,c.checkpointDigest(f.first)),/signature mismatch/);});
test('duplicate public key under distinct identity rejected',()=>{const f=fixture();const p=[f.initial[0],{...f.initial[0],id:'alias'}];assert.throws(()=>c.verifyCheckpointChain([f.first],id,p,c.checkpointDigest(f.first)),/DENY/);});
test('externally forbidden witness fingerprint rejected',()=>{const f=fixture();const {createPublicKey}=require('node:crypto');const fp=createHash('sha256').update(createPublicKey(f.initial[0].publicKeyPem).export({type:'spki',format:'der'})).digest('hex');assert.throws(()=>c.verifyCheckpointChain([f.first],id,f.initial,c.checkpointDigest(f.first),[fp]),/DENY/);});
test('four-signature historical rotation accepted',()=>{const f=fixture();assert.equal(h.verifyWitnessHistory(f.history,id,f.initial,f.tip).epochsChecked,2);});
test('incomplete rotation quorum rejected',()=>{const f=fixture();f.event.signatures.pop();assert.throws(()=>h.verifyWitnessHistory(f.history,id,f.initial,f.tip),/DENY/);});
test('historical checkpoint handoff across rotation accepted',()=>{const f=fixture();assert.equal(h.verifyHistoricalHandoffs([{rosterEpoch:0,checkpoint:f.first},{rosterEpoch:1,checkpoint:f.second}],f.history,id,f.initial,f.tip,c.checkpointDigest(f.second)).handoffsChecked,2);});
test('retired signer rejected after rotation',()=>{const f=fixture();const second=cp(f.old,2,c.checkpointDigest(f.first));assert.throws(()=>h.verifyHistoricalHandoffs([{rosterEpoch:0,checkpoint:f.first},{rosterEpoch:1,checkpoint:second}],f.history,id,f.initial,f.tip,c.checkpointDigest(second)),/DENY/);});
test('valid signed history with stale external roster anchor rejected',()=>{const f=fixture();assert.throws(()=>h.verifyWitnessHistory(f.history,id,f.initial,f.gen),/tip mismatch/);});
test('rotation with forged signature rejected despite recomputed tip',()=>{const f=fixture();f.event.signatures[0].signature=Buffer.alloc(64).toString('base64');assert.throws(()=>h.verifyWitnessHistory(f.history,id,f.initial,h.transitionDigest(f.event)),/signature mismatch/);});
