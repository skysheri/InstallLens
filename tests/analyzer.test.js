const {test}=require("node:test");
const assert=require("node:assert/strict");
const a=require("../src/analyzer");
const fs=require("node:fs");
const {spawnSync}=require("node:child_process");
test("captures download, elevation, registry and persistence",()=>{
 const r=a.analyze(fs.readFileSync("examples/installer.ps1","utf8"));
 for(const k of ["privilege","network","execution","registry","persistence","filesystem"])assert.ok(r.counts[k]>0,k);
 assert.equal(r.edges.length,1);assert.equal(r.edges[0].kind,"shared-target");
});
test("correlation requires ordering and matching literal path",()=>{
 assert.equal(a.analyze("Start-Process a.exe\nInvoke-WebRequest x -OutFile a.exe").edges.length,0);
 assert.equal(a.analyze("Invoke-WebRequest x -OutFile a.exe\nStart-Process b.exe").edges.length,0);
});
test("skips whole-line comments and PowerShell blocks",()=>{
 assert.equal(a.analyze("# Invoke-WebRequest x\n<#\nStart-Process x\n#>\nWrite-Output hello").effects.length,0);
});
test("tracks continued lines",()=>{
 const r=a.analyze("Invoke-WebRequest \x60\n -OutFile 'a.exe'\nStart-Process a.exe");
 assert.equal(r.effects[0].line,1);assert.equal(r.effects[0].end,2);assert.equal(r.edges.length,1);
});
test("CMD recognizes task and skips rem",()=>{
 const r=a.analyze("REM schtasks /create\nschtasks /create /tn demo\nreg add HKCU\\Software\\Demo",{language:"cmd"});
 assert.equal(r.counts.persistence,1);assert.equal(r.counts.registry,1);
});
test("shell recognizes packages and elevation",()=>{const r=a.analyze("sudo apt install demo\nrm -r ./demo",{language:"shell"});assert.ok(r.counts.privilege&&r.counts.packages&&r.counts.filesystem);});
test("summary removes literal evidence and target",()=>{const r=a.analyze("Invoke-WebRequest https://example.invalid/very-private");const s=JSON.stringify(a.publicSummary(r));assert.ok(!s.includes("very-private"));assert.ok(!s.includes("example.invalid"));});
test("binary inspection does not infer safety",()=>{assert.match(a.inspectBinary(new Uint8Array([77,90])).format,/MZ/);assert.match(a.inspectBinary(new Uint8Array([77,90])).warning,/no signature/);});
test("input limits and unsupported dialect",()=>{assert.throws(()=>a.analyze("x".repeat(a.MAX_BYTES+1)),/1 MiB/);assert.throws(()=>a.analyze("hello",{language:"unknown"}),/Unsupported/);});
test("large result is marked incomplete",()=>{const r=a.analyze("Start-Process x.exe\n".repeat(1100));assert.equal(r.effects.length,1000);assert.equal(r.capped,true);});
test("CLI summary, detail and fail-high",()=>{let p=spawnSync(process.execPath,["src/cli.js","examples/installer.ps1","--fail-high"],{encoding:"utf8"});assert.equal(p.status,1);assert.ok(!p.stdout.includes("updates.example.invalid"));p=spawnSync(process.execPath,["src/cli.js","examples/installer.ps1","--details"],{encoding:"utf8"});assert.equal(p.status,0);assert.ok(p.stdout.includes("updates.example.invalid"));});
test("unknown behavior not declared safe",()=>{const r=a.analyze("iex $command");assert.ok(r.counts.uncertainty);assert.ok(r.limitations.length);});
test("overlong logical line flags incomplete",()=>{const r=a.analyze("x".repeat(16001));assert.equal(r.capped,true);});
test("action rejects paths outside workspace and emits structural summary",()=>{
 const env={...process.env,GITHUB_WORKSPACE:process.cwd(),INSTALLLENS_FAIL_HIGH:"false",INSTALLLENS_SCRIPT:"examples/installer.ps1"};
 let p=spawnSync(process.execPath,["src/action.js"],{env,encoding:"utf8"});assert.equal(p.status,0);assert.equal(JSON.parse(p.stdout).chainCount,1);assert.ok(!p.stdout.includes("example.invalid"));
 p=spawnSync(process.execPath,["src/action.js"],{env:{...env,INSTALLLENS_SCRIPT:"../BreakMap/README.md"},encoding:"utf8"});assert.equal(p.status,2);
});
