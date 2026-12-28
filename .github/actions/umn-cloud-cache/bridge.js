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
const jobsRoot=path.resolve(process.env.GITHUB_WORKSPACE||process.cwd(),"runtime","umn-cloud-cache-jobs");
fs.mkdirSync(jobsRoot,{recursive:true});
const shaFile=p=>crypto.createHash("sha256").update(fs.readFileSync(p)).digest("hex");
function send(res,status,value){res.writeHead(status,{"Content-Type":"application/json","Cache-Control":"no-store"});res.end(JSON.stringify(value));}
function authorized(req){
 const auth=String(req.headers.authorization||"");
 const supplied=auth.startsWith("Bearer ")?Buffer.from(auth.slice(7)):Buffer.alloc(0);
 const expected=Buffer.from(secret);
 return supplied.length===expected.length&&crypto.timingSafeEqual(supplied,expected);
}
function jobPath(id){return path.join(jobsRoot,id+".json");}
function readJob(id){try{return JSON.parse(fs.readFileSync(jobPath(id),"utf8"));}catch{return null;}}
function writeJob(id,value){
 const target=jobPath(id),tmp=target+".tmp";
 fs.writeFileSync(tmp,JSON.stringify({...value,job_id:id,updated_at:Date.now()}),{mode:0o600});
 fs.renameSync(tmp,target);
}
const queue=[];
const activeUserJobs=new Map();
const queuedUserJobs=new Map();
let activeSnapshot=false;
let snapshotStartTimer=null;
function scheduleSnapshotQueue(){
 if(activeSnapshot||snapshotStartTimer||!queue.length)return;
 // A short quiet window batches rapid WebDAV PUT/MOVE operations into one
 // account-wide cache reconciliation instead of rescanning the entire account
 // after every individual file.
 snapshotStartTimer=setTimeout(()=>{
  snapshotStartTimer=null;
  runSnapshotQueue();
 },3500);
}
function enqueueSnapshot(id,origin,userId=""){
 if(origin.kind==="periodic"&&(activeSnapshot||queue.some(item=>item.origin.kind==="periodic")))return null;
 if(userId&&queuedUserJobs.has(userId)){const existing=queuedUserJobs.get(userId);console.log("[UMN Cloud Cache] Coalesced file mutation into queued snapshot job="+existing+" account="+crypto.createHash("sha256").update(userId).digest("hex").slice(0,16)+" path="+origin.path);return existing;}
 if(userId&&activeUserJobs.has(userId)){
  writeJob(id,{status:"queued",stage:"Waiting for the current account snapshot; latest file changes will be included",percent:0,origin});
  queue.push({id,origin,userId});
  queuedUserJobs.set(userId,id);
  console.log("[UMN Cloud Cache] Coalesced mutations during active account snapshot into one follow-up job="+id+" account="+crypto.createHash("sha256").update(userId).digest("hex").slice(0,16));
  return id;
 }
 writeJob(id,{status:"queued",stage:"Waiting for the cache worker",percent:0,origin});
 queue.push({id,origin,userId});
 if(userId)queuedUserJobs.set(userId,id);
 console.log("[UMN Cloud Cache] Snapshot queued job="+id+" account="+(userId?crypto.createHash("sha256").update(userId).digest("hex").slice(0,16):"all")+" kind="+origin.kind+" path="+(origin.path||"/")+". A unique key will be created for each changed file and folder.");
 scheduleSnapshotQueue();
 return id;
}
function loadRegisteredUserIds(){
 const workspace=path.resolve(process.env.GITHUB_WORKSPACE||process.cwd());
 const database=path.join(workspace,"database","umn-cloud","umn-cloud.sqlite3");
 const code=[
  "import json, sqlite3, sys",
  "db=sqlite3.connect('file:'+sys.argv[1]+'?mode=ro',uri=True,timeout=10)",
  "db.execute('PRAGMA busy_timeout=10000')",
  "rows=db.execute(\"SELECT user_id FROM accounts WHERE lower(trim(status))='active' AND COALESCE(CAST(email_verified_at AS INTEGER),0)>0 ORDER BY user_id\").fetchall()",
  "print(json.dumps([str(row[0]) for row in rows]))",
  "db.close()"
 ].join("\\n");
 const output=execFileSync("python3",["-c",code,database],{encoding:"utf8",stdio:["ignore","pipe","pipe"]});
 const ids=JSON.parse(output);
 if(!Array.isArray(ids)||ids.some(id=>typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id)))throw new Error("The live UMN Identity database returned an invalid active-account scope.");
 return ids;
}
function runSnapshotQueue(){
 if(activeSnapshot||!queue.length)return;
 const job=queue[0];
 let registeredUserIds;
 try{registeredUserIds=loadRegisteredUserIds();}
 catch(error){
  queue.shift();
  if(job.userId&&queuedUserJobs.get(job.userId)===job.id)queuedUserJobs.delete(job.userId);
  writeJob(job.id,{status:"failed",stage:"Could not refresh the live UMN Identity account scope",percent:0,error:String(error.message||error).slice(0,300),origin:job.origin});
  console.error("[UMN Cloud Cache] Cannot refresh live UMN Identity scope before snapshot:",error.message);
  scheduleSnapshotQueue();
  return;
 }
 queue.shift();
 if(job.userId&&!registeredUserIds.includes(job.userId)){
  if(queuedUserJobs.get(job.userId)===job.id)queuedUserJobs.delete(job.userId);
  writeJob(job.id,{status:"complete",stage:"Snapshot skipped because this account is no longer active",percent:100,skipped:true,origin:job.origin});
  console.log("[UMN Cloud Cache] Skipped stale snapshot request for an account no longer present in active UMN Identity.");
  scheduleSnapshotQueue();
  return;
 }
 activeSnapshot=true;
 if(job.userId){queuedUserJobs.delete(job.userId);activeUserJobs.set(job.userId,job.id);}
 const progressFile=jobPath(job.id);
 writeJob(job.id,{status:"running",stage:"Waiting for the Admin-Vault write to finish",percent:1,origin:job.origin});
 const workerLogPath=path.resolve(process.env.GITHUB_WORKSPACE||process.cwd(),"logs","umn-cloud-cache-bridge.log");
 fs.mkdirSync(path.dirname(workerLogPath),{recursive:true});
 const workerLogFd=fs.openSync(workerLogPath,"a");
 const workspace=path.resolve(process.env.GITHUB_WORKSPACE||process.cwd());
 const vaultLock=path.resolve(workspace,"runtime",".umn-cloud-vault-sync.lock");
 // Hold a shared flock for the entire snapshot. Admin-Vault sync uses an
 // exclusive flock on the same file, so Git index/tree reads cannot race a
 // concurrent git add/commit/push.
 const child=spawn("flock",["-s",vaultLock,process.execPath,path.join(__dirname,"index.js")],{
  env:{...process.env,UMN_CLOUD_CACHE_USER_IDS:JSON.stringify(registeredUserIds),UMN_CLOUD_CACHE_BACKGROUND_RUN:"1",UMN_CLOUD_CACHE_PROGRESS_FILE:progressFile,UMN_CLOUD_CACHE_USER_ID:job.userId||""},
  stdio:["ignore",workerLogFd,workerLogFd]
 });
 fs.closeSync(workerLogFd);
 console.log("[UMN Cloud Cache] Worker started job="+job.id+" pid="+child.pid+"; waiting for the shared Admin-Vault read lock before scanning.");
 let settled=false;
 const finish=(code,error=null)=>{
  if(settled)return;
  settled=true;
  const latest=readJob(job.id)||{};
  if(code===0)writeJob(job.id,{...latest,status:"complete",stage:"Unique cache keys saved and metadata index committed",percent:100,origin:job.origin});
  else writeJob(job.id,{...latest,status:"failed",stage:error?"Cache worker could not start":"Cache snapshot failed",error:String(error?.message||("Cache worker exited with code "+code)).slice(0,300),origin:job.origin});
  console.log("[UMN Cloud Cache] Worker finished job="+job.id+" status="+(code===0?"complete":"failed")+" exit_code="+code+(error?" error="+String(error.message||error):""));
  if(job.userId)activeUserJobs.delete(job.userId);
  activeSnapshot=false;scheduleSnapshotQueue();
 };
 child.on("error",error=>finish(-1,error));
 child.on("close",code=>finish(code));
}
const server=http.createServer(async(req,res)=>{
 if(req.method==="GET"&&req.url==="/health"){send(res,200,{ok:true,snapshot_worker:"ready",snapshot_active:activeSnapshot,queued_snapshots:queue.length});return;}
 if(!authorized(req)){send(res,401,{error:"unauthorized"});return;}
 if(req.method==="POST"&&req.url==="/snapshot"){
  let raw="";
  req.on("data",chunk=>{raw+=chunk;if(raw.length>8192)req.destroy();});
  req.on("end",()=>{
   let body={};try{body=raw?JSON.parse(raw):{};}catch{send(res,400,{error:"invalid_json"});return;}
   const id=crypto.randomUUID().replace(/-/g,"");
   const kind=String(body.kind||"file");
   const relative=String(body.path||"");
   const userId=String(body.user_id||"");
   const pathParts=relative.replace(/\\/g,"/").split("/");
   if(!["file","folder"].includes(kind)||relative.length>2048||pathParts.some(part=>part===".."||part===".")||!/^[A-Za-z0-9_-]{1,128}$/.test(userId)){send(res,400,{error:"invalid_snapshot_request"});return;}
   const queuedId=enqueueSnapshot(id,{kind,path:relative},userId);
   if(!queuedId){send(res,503,{error:"snapshot_queue_unavailable"});return;}
   send(res,202,{ok:true,job_id:queuedId});
  });
  return;
 }
 if(req.method==="GET"&&req.url.startsWith("/snapshot/status?")){
  const url=new URL(req.url,"http://127.0.0.1");
  const id=url.searchParams.get("job_id")||"";
  if(!/^[a-f0-9]{32}$/.test(id)){send(res,400,{error:"invalid_job_id"});return;}
  const job=readJob(id);
  if(!job){send(res,404,{error:"snapshot_job_not_found"});return;}
  send(res,200,{ok:true,job});return;
 }
 if(req.method!=="POST"||req.url!=="/restore"){send(res,404,{error:"not_found"});return;}
 let raw="";
 req.on("data",chunk=>{raw+=chunk;if(raw.length>8192)req.destroy();});
 req.on("end",async()=>{
  let body;try{body=JSON.parse(raw);}catch{send(res,400,{error:"invalid_json"});return;}
  const key=String(body.key||"");
  const kind=String(body.kind||"");
  const expected=String(body.sha256||"");
  const validFileKey=/^cloud-[A-Za-z0-9_-]+-file-[a-f0-9]{24}-[a-f0-9]{24}-[a-f0-9]{64}-v2$/.test(key);
  const validFolderKey=/^cloud-[A-Za-z0-9_-]+-minecraft-hosting-[a-f0-9]{24}-[A-Za-z0-9_-]{1,40}-[a-f0-9]{12}-[a-f0-9]{64}-v2$/.test(key);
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
const snapshotTimer=setInterval(()=>{
 const id=crypto.randomUUID().replace(/-/g,"");
 enqueueSnapshot(id,{kind:"periodic",path:""},"");
},60*1000);
snapshotTimer.unref();
