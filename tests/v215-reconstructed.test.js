'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const m=require('../security/v215-independent-durable-receipt-checkpoint-handoff');
test('checkpoint genesis deterministic and separated',()=>{assert.equal(m.checkpointGenesis('alpha'),m.checkpointGenesis('alpha'));assert.notEqual(m.checkpointGenesis('alpha'),m.checkpointGenesis('beta'));});
test('empty checkpoint payload denied',()=>assert.throws(()=>m.checkpointPayload({}),/DENY/));
test('empty checkpoint digest denied',()=>assert.throws(()=>m.checkpointDigest({}),/DENY/));
