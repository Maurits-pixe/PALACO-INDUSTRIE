'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const m=require('../security/v216-historical-durable-receipt-witness-succession');
test('malformed history denied',()=>assert.throws(()=>m.verifyWitnessHistory({},'alpha',[],'0'.repeat(64)),/DENY/));
test('invalid transition denied',()=>assert.throws(()=>m.transitionDigest({}),/DENY/));
test('empty witness roster denied',()=>assert.throws(()=>m.rosterGenesis('alpha',[]),/DENY/));
