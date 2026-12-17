"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {createHash}=require("node:crypto");
const {validateResponseHeaders:validate,createArtifactAccumulator:acc}=require("../security/v226-adversarial-transport-verification");
const artifact=Buffer.from("archive");
const challenge={artifactBytes:artifact.length,artifactDigest:createHash("sha256").update(artifact).digest("hex")};
const sig=Buffer.alloc(64).toString("base64");
function response(){return {statusCode:200,httpVersion:"1.1",rawHeaders:["Content-Type","application/octet-stream","Content-Length",String(artifact.length),"X-Palaco-Custodian","c1","X-Palaco-Signature",sig]};}
test("canonical response accepted",()=>assert.equal(validate(response(),challenge,"c1"),sig));
for(const [name,value] of [["content-length","7"],["TRANSFER-ENCODING","chunked"],["Trailer","X-Test"],["Content-Range","bytes 0-6/7"],["Location","https://other.example/"],["Upgrade","websocket"],["Content-Encoding","gzip"],["X-Palaco-Signature",sig]]){
 test("reject extra "+name,()=>{const r=response();r.rawHeaders.push(name,value);assert.throws(()=>validate(r,challenge,"c1"),/DENY/);});
}
test("redirect rejected",()=>assert.throws(()=>validate({...response(),statusCode:302},challenge,"c1"),/DENY/));
test("wrong HTTP version rejected",()=>assert.throws(()=>validate({...response(),httpVersion:"1.0"},challenge,"c1"),/DENY/));
test("wrong custodian rejected",()=>assert.throws(()=>validate(response(),challenge,"c2"),/DENY/));
test("noncanonical length rejected",()=>{const r=response();r.rawHeaders[3]="07";assert.throws(()=>validate(r,challenge,"c1"),/DENY/);});
test("valid fragmented artifact accepted",()=>{const a=acc(challenge);a.push(artifact.subarray(0,2));a.push(artifact.subarray(2));assert.deepEqual(a.finish(true,[]),artifact);});
test("truncated body denied",()=>{const a=acc(challenge);a.push(artifact.subarray(0,2));assert.throws(()=>a.finish(true,[]),/truncated/);});
test("incomplete HTTP message denied",()=>{const a=acc(challenge);a.push(artifact);assert.throws(()=>a.finish(false,[]),/truncated/);});
test("oversized chunk denied and accumulator burned",()=>{const a=acc(challenge);assert.throws(()=>a.push(Buffer.alloc(8)),/oversized/);assert.throws(()=>a.finish(true,[]),/finalized/);});
test("same-length changed artifact denied",()=>{const a=acc(challenge);a.push(Buffer.alloc(7));assert.throws(()=>a.finish(true,[]),/digest mismatch/);});
test("unexpected trailers denied",()=>{const a=acc(challenge);a.push(artifact);assert.throws(()=>a.finish(true,["X-Test","1"]),/ambiguous/);});
test("input buffer mutation cannot alter verified bytes",()=>{const a=acc(challenge),b=Buffer.from(artifact);a.push(b);b.fill(0);assert.deepEqual(a.finish(true,[]),artifact);});
test("finalized accumulator cannot be reused",()=>{const a=acc(challenge);a.push(artifact);a.finish(true,[]);assert.throws(()=>a.push(artifact),/finalized/);});
