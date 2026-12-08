"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const g=require("../security/v224-network-egress-guard");
for(const ip of ["0.0.0.0","10.0.0.1","100.64.0.1","127.0.0.1","169.254.169.254","172.31.255.255","192.0.0.9","192.0.2.1","192.88.99.1","192.168.1.1","198.18.0.1","198.51.100.1","203.0.113.1","224.0.0.1","240.0.0.1","255.255.255.255","::1","::ffff:127.0.0.1","0177.0.0.1"]){
 test("deny "+ip,()=>assert.equal(g.isPublicIPv4(ip),false));
}
test("public IPv4 allowed",()=>assert.equal(g.isPublicIPv4("8.8.8.8"),true));
test("mixed DNS results fail closed",()=>assert.throws(()=>g.validateAnswers([{address:"8.8.8.8",family:4},{address:"127.0.0.1",family:4}]),/DENY/));
test("empty DNS results rejected",()=>assert.throws(()=>g.validateAnswers([]),/DENY/));
test("IPv6 answers rejected",()=>assert.throws(()=>g.validateAnswers([{address:"2001:4860:4860::8888",family:6}]),/DENY/));
test("overlapping custody addresses rejected",()=>assert.throws(()=>g.validateIndependentAnswers(["8.8.8.8","1.1.1.1"],["8.8.8.8"]),/overlap/));
test("disjoint DNS sets yield deterministic pins",()=>assert.deepEqual(g.validateIndependentAnswers(["8.8.8.8","8.8.4.4"],["1.1.1.1"]),["8.8.4.4","1.1.1.1"]));
test("pinned lookup returns only approved address",()=>{const lookup=g.pinnedLookup("custody.example","8.8.8.8");lookup("custody.example",{family:4},(e,ip,f)=>{assert.ifError(e);assert.equal(ip,"8.8.8.8");assert.equal(f,4);});});
test("all-address lookup remains pinned",()=>{g.pinnedLookup("custody.example","8.8.8.8")("custody.example",{all:true},(e,a)=>{assert.ifError(e);assert.deepEqual(a,[{address:"8.8.8.8",family:4}]);});});
test("lookup denies alternate host",()=>{g.pinnedLookup("custody.example","8.8.8.8")("other.example",{},e=>assert.match(e.message,/scope mismatch/));});
test("lookup denies IPv6 family",()=>{g.pinnedLookup("custody.example","8.8.8.8")("custody.example",{family:6},e=>assert.match(e.message,/scope mismatch/));});
test("private socket pin rejected",()=>assert.throws(()=>g.pinnedLookup("custody.example","127.0.0.1"),/DENY/));
