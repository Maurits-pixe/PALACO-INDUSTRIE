"use strict";
// Test-only child: waits for parent IPC GO, attempts exactly one SQLite consume.
const fs=require("node:fs");
const {DurableNonceRegistry}=require("../../security/v200-durable-recipient-nonce");
const config=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));
process.on("message",m=>{
 if(m!=="GO")return;
 let db;
 try{
  db=new DurableNonceRegistry(config.dbFile);
  const result=db.consume(config.proof,config.receipt,config.pem,config.trust,config.expected);
  process.send?.({verdict:"WIN",authorization:result.authorization},()=>{db.close();process.exit(0);});
 }catch(e){
  try{db?.close();}catch{}
  process.send?.({verdict:"DENY",reason:String(e.message)},()=>process.exit(0));
 }
});
process.send?.({verdict:"READY"});
