"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const m=require("../security/v223-authenticated-custody-transport");
const endpoint={custodianId:"c1",url:"https://custody.example/archive",spkiSha256:"a".repeat(64)};
test("canonical HTTPS endpoint accepted",()=>{const x=m.normalizeEndpoint(endpoint);assert.equal(x.hostname,"custody.example");assert.equal(Object.isFrozen(x),true);});
for(const [name,url] of [["plain HTTP","http://custody.example/archive"],["credentials","https://user:pass@custody.example/archive"],["fragment","https://custody.example/archive#x"],["query","https://custody.example/archive?q=x"],["nonstandard port","https://custody.example:8443/archive"],["IP literal","https://127.0.0.1/archive"],["single label","https://localhost/archive"],["trailing dot","https://custody.example./archive"],["noncanonical case","https://CUSTODY.example/archive"]]){
 test(name+" rejected",()=>assert.throws(()=>m.normalizeEndpoint({...endpoint,url}),/DENY/));
}
test("invalid pin rejected",()=>assert.throws(()=>m.normalizeEndpoint({...endpoint,spkiSha256:"bad"}),/DENY/));
test("unexpected endpoint field rejected",()=>assert.throws(()=>m.normalizeEndpoint({...endpoint,extra:true}),/DENY/));
test("accessor endpoint rejected without invocation",()=>{const e={...endpoint};Object.defineProperty(e,"url",{enumerable:true,get(){throw Error("getter executed");}});assert.throws(()=>m.normalizeEndpoint(e),/non-data/);});
test("invalid registry rejected before network",async()=>assert.rejects(m.retrieveIndependentCustody({},[],[endpoint,endpoint]),/invalid transport configuration/));
test("hostname mismatch is rejected",()=>{const err=m.checkCertificate("custody.example",{subjectaltname:"DNS:other.example"},endpoint.spkiSha256);assert.ok(err instanceof Error);});
test("invalid certificate pin material rejected",()=>{const err=m.checkCertificate("custody.example",{subjectaltname:"DNS:custody.example",raw:Buffer.from("invalid")},endpoint.spkiSha256);assert.match(err.message,/invalid peer certificate/);});
