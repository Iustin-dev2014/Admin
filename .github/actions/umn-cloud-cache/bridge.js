const http=require("http");
const fs=require("fs");
const path=require("path");
const os=require("os");
const crypto=require("crypto");
const {execFileSync,spawn}=require("child_process");
const {restoreCache}=require("@actions/cache");
const tokenFile=process.env.UMN_CLOUD_CACHE_BRIDGE_TOKEN_FILE||"runtime/umn-cloud-cache-bridge.token";
const secret=fs.readFileSync(tokenFile,"utf8").trim();
if(!process.env.ACTIONS_RUNTIME_TOKEN||!(process.env.ACTIONS_RUNTIME_URL||process.env.ACTIONS_RESULTS_URL)) throw new Error("GitHub Actions cache runtime credentials are unavailable to the UMN Cloud bridge.");
const shaFile=p=>crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
function send(res,status,value){res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store"});res.end(JSON.stringify(value));}
const server=http.createServer(async(req,res)=>{
 if(req.method==="GET"&&req.url==="/health"){send(res,200,{ok:true});return;}
 if(req.method!=="POST"||req.url!=="/restore"){send(res,404,{error:"not_found"});return;}
 const auth=String(req.headers.authorization||"");
 const supplied=auth.startsWith("Bearer ")?Buffer.from(auth.slice(7)):Buffer.alloc(0);
 const expected=Buffer.from(secret);
 if(supplied.length!==expected.length||!crypto.timingSafeEqual(supplied,expected)){send(res,401,{error:"unauthorized"});return;}
 let raw="";
 req.on("data",chunk=>{raw+=chunk;if(raw.length>8192){req.destroy();}});
 req.on("end",async()=>{
  let body;try{body=JSON.parse(raw);}catch{send(res,400,{error:"invalid_json"});return;}
  const key=String(body.key||"");
  const kind=String(body.kind||"");
  const expected=String(body.sha256||"");
  const validFileKey=/^cloud-[A-Za-z0-9_-]+-file-[a-f0-9]{24}-[a-f0-9]{24}-[a-f0-9]{64}$/.test(key);
  const validFolderKey=/^cloud-[A-Za-z0-9_-]+-minecraft-hosting-[a-f0-9]{24}-[A-Za-z0-9_-]{1,40}-[a-f0-9]{12}-[a-f0-9]{64}$/.test(key);
  if(!((kind==="file"&&validFileKey)||(kind==="folder"&&validFolderKey))||!/^[a-f0-9]{64}$/.test(expected)){send(res,400,{error:"invalid_cache_request"});return;}
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),"umn-cloud-live-"));
  const item=path.join(dir,"item");
  try{
   const hit=await restoreCache([item],key);
   if(hit!==key){send(res,404,{error:"cache_missing"});return;}
   const manifest=JSON.parse(fs.readFileSync(path.join(item,".umn-cache-manifest.json"),"utf8"));
   if(manifest.kind!==kind||manifest.sha256!==expected){send(res,422,{error:"cache_manifest_mismatch"});return;}
   if(kind==="file"){
    const payload=path.join(item,"payload");
    if(!fs.statSync(payload).isFile()||shaFile(payload)!==expected){send(res,422,{error:"cache_integrity_failed"});return;}
    res.writeHead(200,{"Content-Type":"application/octet-stream","Content-Length":fs.statSync(payload).size,"X-UMN-Cache-Kind":"file","X-UMN-Cache-SHA256":expected,"Cache-Control":"no-store"});
    const stream=fs.createReadStream(payload);stream.on("error",()=>res.destroy());stream.pipe(res);stream.on("close",()=>fs.rmSync(dir,{recursive:true,force:true}));
   }else{
    const tree=path.join(item,"tree");
    const archive=path.join(dir,"tree.tar.gz");
    execFileSync("tar",["-czf",archive,"-C",item,"tree"]);
    const stat=fs.statSync(archive);
    res.writeHead(200,{"Content-Type":"application/gzip","Content-Length":stat.size,"X-UMN-Cache-Kind":"folder","X-UMN-Cache-SHA256":expected,"Cache-Control":"no-store"});
    const stream=fs.createReadStream(archive);stream.on("error",()=>res.destroy());stream.pipe(res);stream.on("close",()=>fs.rmSync(dir,{recursive:true,force:true}));
   }
  }catch(error){if(!res.headersSent)send(res,500,{error:"cache_restore_failed",detail:String(error.message||error).slice(0,300)});else res.destroy();fs.rmSync(dir,{recursive:true,force:true});}
 });
});
server.listen(8765,"127.0.0.1",()=>{
 console.log("[UMN Cloud Cache Bridge] Listening on 127.0.0.1:8765");
});
let snapshotRunning=false;
async function runPeriodicSnapshot(){
 if(snapshotRunning) return;
 snapshotRunning=true;
 const script=path.join(__dirname,"index.js");
 const child=spawn(process.execPath,[script],{
  env:{...process.env,UMN_CLOUD_CACHE_BACKGROUND_RUN:"1"},
  stdio:"inherit"
 });
 child.on("error",error=>console.error("[UMN Cloud Cache] Periodic snapshot could not start:",error.message));
 child.on("close",code=>{
  if(code!==0) console.error("[UMN Cloud Cache] Periodic snapshot exited with code",code);
  snapshotRunning=false;
 });
}
const snapshotTimer=setInterval(runPeriodicSnapshot,60*1000);
snapshotTimer.unref();
