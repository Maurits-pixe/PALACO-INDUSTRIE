'use strict';
const test=require('node:test');
const assert=require('node:assert/strict');
const m=require('../security/v217-historical-witness-split-view-quarantine');
const a=require('../security/v217-durable-split-view-incident-register');
const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
test('malformed split views denied',()=>assert.throws(()=>m.detectHistoricalWitnessSplitView({},{}),/DENY/));
test('invalid incident sequence denied',()=>assert.throws(()=>a.entryDigest(0,'0'.repeat(64),'0'.repeat(64),'0'.repeat(64)),/DENY/));
test('incident bootstrap, reopen, audit and wrong anchor denial',()=>{const dir=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'palaco-217-')));let db;try{const file=path.join(dir,'archive.sqlite');db=new a.DurableSplitViewIncidentRegister(file,'alpha');const g=a.genesis('alpha');assert.throws(()=>db.bootstrap('0'.repeat(64)),/DENY/);db.bootstrap(g);assert.throws(()=>db.bootstrap(g),/DENY/);assert.throws(()=>db.append({},g),/DENY/);db.close();db=new a.DurableSplitViewIncidentRegister(file,'alpha');assert.equal(db.audit(g).incidentsChecked,0);assert.equal(db.audit(g).releaseAllowed,false);assert.throws(()=>db.audit('0'.repeat(64)),/DENY/);}finally{if(db)db.close();fs.rmSync(dir,{recursive:true,force:true});}});
