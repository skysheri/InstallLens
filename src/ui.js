"use strict";
const $=id=>document.getElementById(id);
const api=window.InstallLens;
let report=null, loadToken=0;
const demo="# Synthetic example — do not execute\n#requires -RunAsAdministrator\nInvoke-WebRequest -Uri 'https://updates.example.invalid/demo.msi' -OutFile 'C:\\Temp\\demo.msi'\nStart-Process -FilePath 'C:\\Temp\\demo.msi'\nNew-Item -Path 'C:\\DemoApp' -ItemType Directory\nSet-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run' -Name Demo -Value 'C:\\DemoApp\\demo.exe'";
const el=(tag,text,cls)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;if(cls)n.className=cls;return n;};
for(const [k,v] of Object.entries(api.CATEGORIES)){const o=el("option",v[0]);o.value=k;$("filter").append(o);}
function message(s){$("status").textContent=s;}
function reset(){
 report=null;$("export").disabled=true;
 for(const id of ["total","high","chains"])$(id).textContent="—";
 $("categories").replaceChildren();$("graph").replaceChildren(el("p","Run an analysis to see potential relationships.","empty"));
 $("findings").replaceChildren();const tr=el("tr"),td=el("td","No analysis yet.","empty");td.colSpan=4;tr.append(td);$("findings").append(tr);
 $("binary").hidden=true;$("binary").replaceChildren();
 $("limits").textContent="A static analysis is not a security verdict. Unrecognized commands and runtime behavior may be missed.";
}
function renderFindings(){
 if(!report)return;
 const q=$("search").value.toLowerCase(), category=$("filter").value;
 const matches=report.effects.filter(e=>(!category||e.category===category)&&(!q||[e.title,e.evidence,e.category].join(" ").toLowerCase().includes(q)));
 $("findings").replaceChildren();
 for(const e of matches){const row=el("tr");const t=el("td");t.append(el("span",e.severity,"tag "+e.severity));row.append(el("td",String(e.line)+(e.end!==e.line?"–"+e.end:"")),el("td",e.title),t,el("td",e.evidence));$("findings").append(row);}
 if(!matches.length){const row=el("tr"),t=el("td","No matching findings. This does not prove safety.","empty");t.colSpan=4;row.append(t);$("findings").append(row);}
}
function analyze(){
 ++loadToken;reset();
 try{
  const s=$("source").value;if(!s.trim())throw new Error("Enter a non-empty script.");
  report=api.analyze(s,{language:$("language").value});$("export").disabled=false;
  $("total").textContent=report.effects.length;$("high").textContent=report.effects.filter(e=>e.severity==="high").length;$("chains").textContent=report.edges.length;
  const max=Math.max(1,...Object.values(report.counts));
  for(const [k,v] of Object.entries(report.counts)){const row=el("div",undefined,"category"),p=el("progress");p.max=max;p.value=v;p.setAttribute("aria-label",api.CATEGORIES[k][0]);row.append(el("span",api.CATEGORIES[k][0]),p,el("span",String(v)));$("categories").append(row);}
  $("graph").replaceChildren();
  for(const edge of report.edges.slice(0,100)){const pair=el("div",undefined,"chain");for(const [i,id] of [edge.from,edge.to].entries()){if(i)pair.append(el("div","→","arrow"));const e=report.effects[id-1],n=el("div",undefined,"node");n.append(el("strong","Line "+e.line),el("div",e.title));pair.append(n);}pair.append(el("p",edge.target+" — "+edge.explanation));$("graph").append(pair);}
  if(!report.edges.length)$("graph").append(el("p","No shared-target download-to-execution chain detected.","empty"));
  if(report.edges.length>100)$("graph").append(el("p","Showing first 100 chains.","muted"));
  $("limits").textContent=report.limitations.join(" ")+(report.capped?" Analysis incomplete: finding or line limit reached.":"");
  renderFindings();message("Reviewed "+report.lines+" lines. Nothing was executed.");
 }catch(e){message(e.message);}
}
$("analyze").addEventListener("click",analyze);
$("sample").addEventListener("click",()=>{$("source").value=demo;$("language").value="powershell";$("file").value="";analyze();});
$("clear").addEventListener("click",()=>{++loadToken;$("file").value="";$("source").value="";$("filter").value="";$("search").value="";reset();message("Cleared.");});
$("source").addEventListener("input",()=>{++loadToken;reset();message("Script changed. Analyze again.");});
$("language").addEventListener("change",()=>{++loadToken;reset();message("Language changed. Analyze again.");});
$("filter").addEventListener("change",renderFindings);$("search").addEventListener("input",renderFindings);
$("file").addEventListener("change",async()=>{
 const f=$("file").files[0],token=++loadToken;if(!f)return;
 reset();$("source").value="";
 try{
  const lang=api.languageFor(f.name);
  if(!lang&&/\.(exe|msi)$/i.test(f.name)){const buf=await f.slice(0,8).arrayBuffer();if(token!==loadToken)return;const b=api.inspectBinary(new Uint8Array(buf),f.size);$("binary").hidden=false;$("binary").append(el("h3",b.format),el("p",String(b.bytes)+" bytes"),el("p",b.warning,"notice"));message("Binary header inspected; no script analysis.");return;}
  if(!lang)throw new Error("Unsupported file extension.");
  if(f.size>api.MAX_BYTES)throw new Error("Script exceeds 1 MiB.");
  const bytes=new Uint8Array(await f.arrayBuffer());if(token!==loadToken)return;
  let enc="utf-8",offset=0;if(bytes[0]===255&&bytes[1]===254){enc="utf-16le";offset=2;}if(bytes[0]===254&&bytes[1]===255){enc="utf-16be";offset=2;}
  const s=new TextDecoder(enc,{fatal:true}).decode(bytes.subarray(offset));if(s.includes("\0"))throw new Error("Unexpected NUL in script.");
  $("source").value=s;$("language").value=lang;analyze();
 }catch(e){if(token===loadToken)message(e.message);}
});
$("export").addEventListener("click",()=>{
 if(!report)return;
 const blob=new Blob([JSON.stringify(api.publicSummary(report),null,2)],{type:"application/json"});
 const href=URL.createObjectURL(blob),a=el("a");a.href=href;a.download="installlens-summary.json";document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(href),1000);
});
