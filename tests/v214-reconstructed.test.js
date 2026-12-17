'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const m=require('../security/v214-durable-external-recovery-receipt-archive');
test('archive genesis deterministic and separated',()=>{assert.equal(m.genesis('alpha'),m.genesis('alpha'));assert.notEqual(m.genesis('alpha'),m.genesis('beta'));});
test('invalid genesis identity denied',()=>assert.throws(()=>m.genesis(''),/DENY/));
test('invalid archive path denied',()=>assert.throws(()=>new m.DurableExternalRecoveryReceiptArchive('relative','alpha','relative','relative'),/DENY/));
