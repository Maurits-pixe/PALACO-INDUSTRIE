"use strict";
const net=require("node:net");
const dns=require("node:dns");
function deny(s){throw new Error("DENY: "+s);}
// Deliberately IPv4-only until an independently reviewed IPv6 policy exists.
// Reject entire special-use ranges conservatively, including exceptions.
const blocked=[
 ["0.0.0.0",8],["10.0.0.0",8],["100.64.0.0",10],["127.0.0.0",8],
 ["169.254.0.0",16],["172.16.0.0",12],["192.0.0.0",24],["192.0.2.0",24],
 ["192.88.99.0",24],["192.168.0.0",16],["198.18.0.0",15],
 ["198.51.100.0",24],["203.0.113.0",24],["224.0.0.0",3]
];
function number(ip){return ip.split(".").reduce((n,x)=>((n*256)+Number(x))>>>0,0);}
function isPublicIPv4(ip){
 if(typeof ip!=="string"||net.isIP(ip)!==4)return false;
 const n=number(ip);
 return !blocked.some(([base,bits])=>{const mask=(0xffffffff<<(32-bits))>>>0;return ((n&mask)>>>0)===((number(base)&mask)>>>0);});
}
function validateAnswers(answers){
 if(!Array.isArray(answers)||answers.length<1||answers.length>64)deny("invalid DNS answer count");
 const out=new Set();
 for(const a of answers){
 if(!a||a.family!==4||!isPublicIPv4(a.address))deny("nonpublic or unsupported DNS address");
 out.add(a.address);
 }
 return Object.freeze([...out].sort());
}
async function resolvePublicIPv4(hostname){
 if(typeof hostname!=="string"||hostname.length>253||!hostname.includes(".")||net.isIP(hostname))deny("invalid DNS hostname");
 // OS resolver returns the complete IPv4 set; mixed public/private is denied.
 return validateAnswers(await dns.promises.lookup(hostname,{family:4,all:true,verbatim:true}));
}
function pinnedLookup(hostname,address){
 if(typeof hostname!=="string"||!isPublicIPv4(address))deny("invalid DNS pin");
 return function lookup(host,options,callback){
 if(typeof options==="function"){callback=options;options={};}
 if(host!==hostname||!options||![undefined,0,4].includes(options.family))return callback(new Error("DENY: DNS pin scope mismatch"));
 if(options.all)return callback(null,[{address,family:4}]);
 return callback(null,address,4);
 };
}
function validateIndependentAnswers(left,right){
 const a=validateAnswers(left.map(address=>({address,family:4})));
 const b=validateAnswers(right.map(address=>({address,family:4})));
 if(a.some(ip=>b.includes(ip)))deny("custody DNS address overlap");
 return Object.freeze([a[0],b[0]]);
}
module.exports={isPublicIPv4,validateAnswers,resolvePublicIPv4,pinnedLookup,validateIndependentAnswers};
