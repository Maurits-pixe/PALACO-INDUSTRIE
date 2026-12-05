"use strict";
const {ConcurrencyAssurance}=require("../../security/v192-concurrency-assurance");
let registry;
try{
  const {file,id,mode}=JSON.parse(process.env.PALACO_V193_WORKER);
  registry=new ConcurrencyAssurance(file,id);
  if(mode==="hold"){
    registry.db.exec("BEGIN IMMEDIATE");
    // Open transaction and intentionally hold it for parent-triggered SIGKILL.
    registry.db.prepare("INSERT INTO v192_intents VALUES(?,?,?,?,?)")
      .run(1,"uncommitted","a".repeat(64),"0".repeat(64),"1".repeat(64));
    if(process.send)process.send({type:"HELD"});
  }else if(mode==="race"){
    process.on("message",m=>{
      if(!m||m.type!=="GO")return;
      try{
        const r=registry.record(m.requestId,m.intentDigest,m.anchor);
        if(process.send)process.send({type:"RESULT",outcome:"WIN",verdict:r.verdict});
      }catch(e){
        if(process.send)process.send({type:"RESULT",outcome:"DENY",error:String(e.message)});
      }finally{registry.close();}
    });
    if(process.send)process.send({type:"READY"});
  }else throw Error("unknown worker mode");
}catch(e){
  if(process.send)process.send({type:"FATAL",error:String(e.message)});
  process.exitCode=2;
}
