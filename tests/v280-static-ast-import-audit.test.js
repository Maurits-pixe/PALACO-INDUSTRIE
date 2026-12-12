"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const {extract} = require("../security/v280-static-ast-import-audit");
const id = name => ({type:"Identifier",name});
const lit = value => ({type:"Literal",value});
const member = (object,property,computed=false,optional=false) => ({type:"MemberExpression",object,property,computed,optional});
const program = expression => ({type:"Program",sourceType:"script",body:[{type:"ExpressionStatement",expression}]});
const call = (callee,args,optional=false) => ({type:"CallExpression",callee,arguments:args,optional});
const exportsMember = () => member(id("module"),id("exports"));
test("direct CommonJS exports assignment is compatible",()=>{
 assert.deepEqual(extract(program({type:"AssignmentExpression",operator:"=",left:exportsMember(),right:{type:"ObjectExpression",properties:[]}})),[]);
});
test("direct static local import is normalized",()=>{
 assert.deepEqual(extract(program(call(id("require"),[lit("./v276-constitutional-source-integrity-gate")]))),["v276-constitutional-source-integrity-gate.js"]);
});
test("allowed builtin does not become a local dependency",()=>{
 assert.deepEqual(extract(program(call(id("require"),[lit("node:crypto")]))),[]);
});
const cases = [
 ["module.require",()=>member(id("module"),id("require"))],
 ["indirect module",()=>id("module")],
 ["computed exports",()=>member(id("module"),lit("exports"),true)],
 ["optional exports",()=>member(id("module"),id("exports"),false,true)],
 ["indirect require",()=>id("require")],
 ["optional require",()=>call(id("require"),[lit("node:crypto")],true)],
 ["nonliteral require",()=>call(id("require"),[id("name")])],
 ["unlisted builtin",()=>call(id("require"),[lit("node:net")])],
 ["dynamic import",()=>({type:"ImportExpression",source:lit("node:crypto")})],
 ...["eval","Function","arguments","globalThis","process","Reflect"].map(name=>[name,()=>id(name)])
];
for(const [name,make] of cases) test("rejects "+name,()=>{
 assert.throws(()=>extract(program(make())),/^Error: DENY:/);
});
test("shared AST nodes fail closed",()=>{
 const shared=id("x");
 assert.throws(()=>extract(program({type:"BinaryExpression",operator:"+",left:shared,right:shared})),/DENY: invalid AST graph/);
});
test("cyclic AST fails closed",()=>{
 const ast=program(id("x"));
 ast.body.push(ast);
 assert.throws(()=>extract(ast),/DENY: invalid AST graph/);
});
