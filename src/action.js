"use strict";
const fs=require("node:fs"),path=require("node:path"),{spawnSync}=require("node:child_process");
try{
 const root=fs.realpathSync(process.env.GITHUB_WORKSPACE||process.cwd());
 const requested=process.env.INSTALLLENS_SCRIPT||"";
 if(!requested||path.isAbsolute(requested))throw new Error("Specify a relative script path");
 const file=fs.realpathSync(path.resolve(root,requested));
 const rel=path.relative(root,file);
 if(!rel||rel===".."||rel.startsWith(".."+path.sep)||path.isAbsolute(rel))throw new Error("Script must remain inside workspace");
 if(!require("./analyzer").languageFor(file))throw new Error("Expected a supported script format");
 const flag=process.env.INSTALLLENS_FAIL_HIGH;
 if(!["true","false"].includes(flag))throw new Error("fail-high must be true or false");
 const args=[path.join(__dirname,"cli.js"),file];if(flag==="true")args.push("--fail-high");
 const result=spawnSync(process.execPath,args,{encoding:"utf8",maxBuffer:2*1024*1024});
 if(result.error||result.status===null||result.status===2)throw new Error("Review failed; verify file and encoding locally");
 process.stdout.write(result.stdout);process.exitCode=result.status;
}catch(e){console.error("InstallLens: "+(e.code?"File access failed":e.message));process.exitCode=2;}
