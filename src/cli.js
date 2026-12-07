#!/usr/bin/env node
"use strict";
const fs=require("node:fs");
const path=require("node:path");
const api=require("./analyzer");
function main(args){
  const usage="Usage: node src/cli.js <script.ps1|.cmd|.bat|.sh|.exe|.msi> [--details] [--fail-high]";
  if(args.includes("--help")){console.log(usage);return 0;}
  const positional=args.filter(x=>!x.startsWith("--"));
  if(positional.length!==1||args.some(x=>x.startsWith("--")&&!["--details","--fail-high"].includes(x))){console.error(usage);return 2;}
  try{
    const file=positional[0], stat=fs.statSync(file);
    if(!stat.isFile())throw new Error("Expected a regular file");
    const language=api.languageFor(file);
    if(!language && /\.(exe|msi)$/i.test(file)){ const fd=fs.openSync(file,"r"); try{const h=Buffer.alloc(8); const n=fs.readSync(fd,h,0,8,0); console.log(JSON.stringify(api.inspectBinary(h.subarray(0,n),stat.size),null,2));return 0;}finally{fs.closeSync(fd);} }
    if(stat.size>api.MAX_BYTES)throw new Error("Script exceeds 1 MiB");
    const data=fs.readFileSync(file);
    if(!language)throw new Error("Unsupported file extension");
    let enc="utf-8",offset=0;
    if(data[0]===255&&data[1]===254){enc="utf-16le";offset=2;}
    if(data[0]===254&&data[1]===255){enc="utf-16be";offset=2;}
    const text=new TextDecoder(enc,{fatal:true}).decode(data.subarray(offset));
    if(text.includes("\0"))throw new Error("Unexpected NUL in script");
    const out=api.analyze(text,{language});
    console.log(JSON.stringify(args.includes("--details")?out:api.publicSummary(out),null,2));
    return args.includes("--fail-high")&&(out.capped||out.effects.some(e=>e.severity==="high"))?1:0;
  }catch(e){console.error("InstallLens: "+(e.code?"File access failed":e.message.replace(/\r?\n/g," ")));return 2;}
}
process.exitCode=main(process.argv.slice(2));
