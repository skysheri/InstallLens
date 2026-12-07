const {chromium}=require("playwright");
const {pathToFileURL}=require("node:url");
const path=require("node:path");
const assert=require("node:assert/strict");
(async()=>{
 const browser=await chromium.launch({headless:true});
 try{
  const page=await browser.newPage({acceptDownloads:true,viewport:{width:1200,height:900}});
  const errors=[],external=[];
  page.on("pageerror",e=>errors.push(e.message));
  page.on("console",m=>{if(m.type()==="error")errors.push(m.text());});
  page.on("request",r=>{if(/^https?:/.test(r.url()))external.push(r.url());});
  await page.goto(pathToFileURL(path.resolve("index.html")).href);
  await page.locator("#sample").click();
  assert.equal(await page.locator("#chains").textContent(),"1");
  await page.locator("#filter").selectOption("network");
  assert.equal(await page.locator("#findings tr").count(),1);
  const pending=page.waitForEvent("download");
  await page.locator("#export").click();
  const dl=await pending;
  assert.equal(dl.suggestedFilename(),"installlens-summary.json");
  const stream=await dl.createReadStream();let text="";for await(const chunk of stream)text+=chunk;
  assert.equal(JSON.parse(text).chainCount,1);assert.ok(!text.includes("example.invalid"));
  await page.locator("#clear").click();assert.equal(await page.locator("#export").isEnabled(),false);
  await page.locator("#file").setInputFiles("examples/installer.ps1");
  await page.waitForFunction(()=>document.getElementById("chains").textContent==="1");
  await page.locator("#filter").selectOption("");
  await page.screenshot({path:"demo.png",fullPage:true});
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
  assert.deepEqual(errors,[]);assert.deepEqual(external,[]);
  console.log("UI smoke test passed: demo, filter, privacy export, file import, mobile width, no network.");
 }finally{await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
