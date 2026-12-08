"use strict";
const fs=require("node:fs"),path=require("node:path");
function canonicalFile(filename){
  if(typeof filename!=="string"||!path.isAbsolute(filename)||filename===":memory:")
    throw new Error("DENY: absolute persistent database required");
  const dir=path.dirname(filename);
  if(fs.realpathSync.native(dir)!==dir||!fs.lstatSync(dir).isDirectory()||
     fs.lstatSync(dir).isSymbolicLink())
    throw new Error("DENY: unsafe database directory");
  try{
    const stat=fs.lstatSync(filename);
    if(!stat.isFile()||stat.isSymbolicLink())throw new Error("DENY: unsafe database file");
  }catch(e){if(e.code!=="ENOENT")throw e;}
  return filename;
}
module.exports={canonicalFile};
