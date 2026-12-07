/* InstallLens: deterministic, static, offline effect review. */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.InstallLens = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  "use strict";
  const MAX_BYTES = 1024 * 1024;
  const CATEGORIES = {
    privilege: ["Privileges", "high"],
    network: ["Network access", "medium"],
    execution: ["Process execution", "medium"],
    persistence: ["Persistence", "high"],
    registry: ["Registry changes", "medium"],
    filesystem: ["File changes", "medium"],
    security: ["Security settings", "high"],
    packages: ["Package installation", "medium"],
    uncertainty: ["Unresolved behavior", "review"]
  };
  // These match recognizable syntax, not execution semantics. Quoted strings can match.
  const RULES = [
    ["security", "Security configuration", /\b(?:Set-MpPreference|Add-MpPreference|DisableAntiSpyware|Set-NetFirewallProfile|netsh\s+advfirewall|Set-ExecutionPolicy|bcdedit(?:\.exe)?)\b/i],
    ["privilege", "Elevated execution requested", /(?:#requires\s+-runasadministrator|\b-Verb\s+["']?RunAs\b|\bsudo\b|\brunas(?:\.exe)?\s+|\bStart-Process\b.*\bRunAs\b)/i],
    ["persistence", "Scheduled task", /\b(?:Register-ScheduledTask|New-ScheduledTask|schtasks(?:\.exe)?\s+\/create)\b/i],
    ["persistence", "Service installation or configuration", /\b(?:New-Service|Set-Service|sc(?:\.exe)?\s+(?:create|config)|systemctl\s+enable)\b/i],
    ["persistence", "Startup or Run registry location", /(?:\\(?:CurrentVersion\\Run(?:Once)?|Start Menu\\Programs\\Startup)\b|\bStartupFolder\b|\bcrontab\b)/i],
    ["registry", "Registry write or deletion", /\b(?:Set-ItemProperty|New-ItemProperty|Remove-ItemProperty|reg(?:\.exe)?\s+(?:add|delete|import))\b/i],
    ["registry", "Registry key creation or removal", /\b(?:New-Item|Remove-Item|Set-Item)\b.*(?:HKLM:|HKCU:|Registry::|HKEY_)/i],
    ["network", "Remote download or network request", /\b(?:Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer|curl(?:\.exe)?|wget(?:\.exe)?|bitsadmin(?:\.exe)?|iwr|irm|certutil(?:\.exe)?\s+.*-urlcache)\b/i],
    ["execution", "Process or interpreter invocation", /(?:\b(?:Start-Process|Invoke-Command|Invoke-Expression|iex|msiexec(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?)\b|\b(?:powershell|pwsh|cmd)(?:\.exe)?\s+(?:-|\/)|^\s*(?:&\s+|bash\s+|sh\s+|\.\/))/i],
    ["execution", "Dynamic or encoded execution", /(?:\b(?:FromBase64String|EncodedCommand|Invoke-Expression|iex)\b|\s-enc\s|\beval\s)/i],
    ["filesystem", "File or directory creation / modification", /\b(?:Copy-Item|Move-Item|New-Item|Set-Content|Add-Content|Out-File|Expand-Archive|mkdir|robocopy|xcopy)\b|^\s*(?:copy|move|cp|mv|install)\s|(?:^|\s)>{1,2}\s*[^&]/i],
    ["filesystem", "File or directory deletion", /\b(?:Remove-Item|Remove-ItemProperty|rmdir|del|erase)\b|^\s*rm\s/i],
    ["packages", "Package install / upgrade", /\b(?:winget|choco|scoop|apt(?:-get)?|dnf|yum|brew|pip(?:3)?|npm)\s+(?:install|upgrade|update|add)\b/i],
    ["uncertainty", "Dynamic value or indirection", /(?:\$\(|\$\{[^}]+\}|\b(?:Invoke-Expression|iex|FromBase64String|EncodedCommand)\b|\s-enc\s|%[^%\s]+%)/i],
  ];
  const normalize = s => s.replace(/["']/g, "").replace(/\\/g, "/").toLowerCase();
  function targets(line) {
    const out = [];
    const add = (type, value) => {
      value = value.replace(/[,;.)]+$/, "");
      if (value && !out.some(x => x.type === type && x.value === value)) out.push({type,value});
    };
    for (const m of line.matchAll(/https?:\/\/[^\s"'<>]+/gi)) add("url",m[0]);
    for (const m of line.matchAll(/(?:"([^"]+)"|'([^']+)'|([^\s"'<>|;&]+))/g)) {
      const v = m[1] || m[2] || m[3];
      if (/^https?:\/\//i.test(v)) continue;
      if (/^(?:HKLM:|HKCU:|HKEY_|Registry::)/i.test(v)) add("registry",v);
      else if (/^(?:[a-z]:[\\/]|\\\\|\.\.?[\\/]|\$env:|%\w+%[\\/]|\$\w+[\\/]|\/[^\s/])/i.test(v) || /\.(?:exe|msi|ps1|bat|cmd|sh|dll|zip)(?:$|["'])/i.test(v)) add("path",v);
    }
    return out.slice(0,16);
  }
  function logicalLines(text, language) {
    const rows = text.replace(/\r\n?/g,"\n").split("\n");
    const result = []; let pending = "", first = 1, inBlock = false, hereEnd = "";
    for (let i=0;i<rows.length;i++) {
      let line = rows[i], t=line.trim();
      if (language==="powershell") {
        if (hereEnd) { if(t===hereEnd) hereEnd=""; continue; }
        if (inBlock) {const end=t.indexOf("#>"); if(end<0) continue; inBlock=false; line=t.slice(end+2);t=line.trim();}
        if(t.startsWith("<#")){const end=t.indexOf("#>",2);if(end<0){inBlock=true;continue;}line=t.slice(end+2);t=line.trim();}
        if (/[@]["']\s*$/.test(t) && /(?:=|\s)@["']\s*$/.test(t)) {hereEnd=t.endsWith('"')?'"@':"'@";}
      }
      if (!pending && (!t || (/^#/.test(t) && !/^#requires\s+-runasadministrator/i.test(t)) || (language==="cmd" && /^(?:::|rem(?:\s|$))/i.test(t)))) continue;
      if (!pending) first=i+1;
      const continuation = language==="powershell" ? /\x60\s*$/ : language==="cmd" ? /\^\s*$/ : /\\\s*$/;
      if (continuation.test(line)) {pending += line.replace(continuation,"")+" "; continue;}
      result.push({line:first,end:i+1,text:pending+line}); pending="";
    }
    if(pending) result.push({line:first,end:rows.length,text:pending});
    return result;
  }
  function languageFor(name) {
    const ext=String(name).toLowerCase().split(".").pop();
    return ({ps1:"powershell",psm1:"powershell",bat:"cmd",cmd:"cmd",sh:"shell",bash:"shell"})[ext]||null;
  }
  function analyze(text, options={}) {
    if(typeof text!=="string") throw new TypeError("Expected script text");
    if(new TextEncoder().encode(text).length>MAX_BYTES) throw new RangeError("Script exceeds 1 MiB");
    const language=options.language||languageFor(options.name||"script.ps1");
    if(!["powershell","cmd","shell"].includes(language)) throw new Error("Unsupported script type; use PowerShell, CMD or shell");
    const effects=[], edges=[]; let capped=false;
    for(const row of logicalLines(text,language)) {
      if(row.text.length>16000){capped=true;continue;}
      // Limit work and report incomplete rather than silently ignoring excess findings.
      if(effects.length>=1000){capped=true;break;}
      for(const [category,title,pattern] of RULES) if(pattern.test(row.text)){
        if(effects.length>=1000){capped=true;break;}
        const ts=targets(row.text);
        effects.push({id:effects.length+1,category,title,severity:CATEGORIES[category][1],
          confidence:category==="uncertainty"?"unresolved":"syntax-match",line:row.line,end:row.end,
          evidence:row.text.slice(0,1000),targets:ts});
      }
    }
    // A chain requires an exact shared literal target and earlier download / later execution.
    const downloads=new Map();
    for(const e of effects){
      if(e.category==="network") for(const t of e.targets.filter(t=>t.type==="path")) {
        const key=normalize(t.value); if(!downloads.has(key))downloads.set(key,[]);downloads.get(key).push(e);
      }
      if(e.category==="execution") for(const t of e.targets.filter(t=>t.type==="path")){
        const prev=(downloads.get(normalize(t.value))||[]).filter(x=>x.line<e.line).at(-1);
        if(prev && !edges.some(x=>x.from===prev.id&&x.to===e.id)) edges.push({from:prev.id,to:e.id,kind:"shared-target",target:t.value,explanation:"Earlier network command and later execution mention the same path; review possible download-to-execution chain."});
      }
    }
    const counts={}; for(const k of Object.keys(CATEGORIES)) counts[k]=effects.filter(e=>e.category===k).length;
    return {schema:1,language,lines:text.split(/\r\n?|\n/).length,counts,effects,edges,capped,
      limitations:["Static heuristic matches, not a verdict or proof of execution.","Comments, quoting, aliases, variables, branches and obfuscation can cause missed or false findings.","Shared paths are evidence of textual correlation only; data flow and output destinations are not proven.","No binary unpacking or dynamic execution."]};
  }
  function publicSummary(r){
    return {schema:r.schema,language:r.language,lines:r.lines,counts:r.counts,chainCount:r.edges.length,capped:r.capped,
      findings:r.effects.map(({id,category,title,severity,confidence,line,end})=>({id,category,title,severity,confidence,line,end})),limitations:r.limitations};
  }
  function inspectBinary(bytes, totalBytes){
    const a=bytes instanceof Uint8Array?bytes:new Uint8Array(bytes);
    let format="unknown";
    if(a[0]===0x4d&&a[1]===0x5a)format="MZ / possible Windows executable";
    if([0xd0,0xcf,0x11,0xe0,0xa1,0xb1,0x1a,0xe1].every((v,i)=>a[i]===v))format="OLE compound file / possible MSI";
    return {format,bytes:totalBytes??a.length,warning:"Header identification only; no signature verification, effect inference or malware verdict."};
  }
  return {analyze,publicSummary,languageFor,inspectBinary,CATEGORIES,MAX_BYTES};
});
