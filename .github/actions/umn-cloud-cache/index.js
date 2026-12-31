const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { saveCache } = require("@actions/cache");
const { spawn, execFileSync } = require("child_process");

const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const fileHash = file => sha(fs.readFileSync(file));
const ownerHash = userId => sha("umn-cloud-owner-v1\\0" + userId).slice(0, 24);
const safeName = name => String(name).normalize("NFKD").replace(/[^A-Za-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40) || "folder";
const transientName = name => name === ".umn-folder" || /\.(?:upload|restore|restore-tree|restore-old|webdav|admin-restore)-[a-f0-9]{6,}$/i.test(name);
const TOTAL_ACTIONS_CACHE_BUDGET = 9_000_000_000;
const CLOUD_CACHE_BUDGET = 1_500_000_000;
const ACTIONS_CACHE_SAFETY_RESERVE = 128 * 1024 * 1024;
let progressTotal=0,progressDone=0,cacheInventoryAvailable=true;
function reportProgress(stage,key=null,extra={}) {
  const file=process.env.UMN_CLOUD_CACHE_PROGRESS_FILE;
  if(!file) return;
  const percent=progressTotal>0?Math.min(98,Math.floor(4+(progressDone/progressTotal)*92)):4;
  const payload={status:"running",stage,percent,completed:progressDone,total:progressTotal,key,...extra,updated_at:Date.now()};
  try {
    fs.mkdirSync(path.dirname(file),{recursive:true});
    const tmp=file+".progress-tmp";
    fs.writeFileSync(tmp,JSON.stringify(payload),{mode:0o600});
    fs.renameSync(tmp,file);
  } catch(error) { console.error("[UMN Cloud Cache] Progress update could not be written:",error.message); }
}
function countCacheObjects(root) {
  let total=0;
  function walk(dir) {
    for(const entry of fs.readdirSync(dir,{withFileTypes:true})) {
      if(transientName(entry.name)) continue;
      if(entry.isSymbolicLink()) throw new Error("Symbolic link found in Cloud tree: "+path.join(dir,entry.name));
      if(entry.isDirectory()) { total++; walk(path.join(dir,entry.name)); }
      else if(entry.isFile()) total++;
    }
  }
  walk(root);
  return total;
}
function copyCloudTree(source,destination) {
  fs.mkdirSync(destination,{recursive:true});
  for(const entry of fs.readdirSync(source,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))) {
    if(transientName(entry.name)) continue;
    const from=path.join(source,entry.name), to=path.join(destination,entry.name);
    if(entry.isSymbolicLink()) throw new Error("Symbolic link found in Cloud tree: "+from);
    if(entry.isDirectory()) copyCloudTree(from,to);
    else if(entry.isFile()) fs.copyFileSync(from,to);
  }
}
const apiHeaders = token => ({Authorization:"Bearer "+token,Accept:"application/vnd.github+json","X-GitHub-Api-Version":"2022-11-28"});
async function listCaches(repo, token) {
  const all=[]; let url="https://api.github.com/repos/"+repo+"/actions/caches?per_page=100";
  while(url) {
    const response=await fetch(url,{headers:apiHeaders(token)});
    if(!response.ok) throw new Error("Cannot list Actions caches (HTTP "+response.status+").");
    const data=await response.json(); all.push(...(data.actions_caches||[]));
    url=(response.headers.get("link")||"").split(",").map(x=>x.match(/<([^>]+)>; rel="next"/)).find(Boolean)?.[1]||null;
  }
  return all;
}

async function deleteCache(repo, token, item) {
  const id = Number(item && item.id);
  if (!Number.isSafeInteger(id) || id <= 0) throw new Error("Refusing to delete a Cloud cache with an invalid cache ID.");
  const response = await fetch("https://api.github.com/repos/" + repo + "/actions/caches/" + id, {
    method: "DELETE",
    headers: apiHeaders(token)
  });
  if (response.status !== 204 && response.status !== 404) {
    throw new Error("Cannot prune superseded Cloud cache " + id + " (HTTP " + response.status + ").");
  }
}
function cacheObjectBytes(root) {
  const stat = fs.lstatSync(root);
  if (stat.isSymbolicLink()) throw new Error("Refusing a symbolic link in a Cloud cache object: " + root);
  if (stat.isFile()) return stat.size;
  if (!stat.isDirectory()) throw new Error("Unsupported Cloud cache object type: " + root);
  let total = 0;
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, {withFileTypes:true})) {
      if (transientName(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) throw new Error("Symbolic link found in Cloud cache object: " + full);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) total += fs.statSync(full).size;
    }
  }
  walk(root);
  return total;
}
function cacheBudgetAllows(totalBytes, cloudBytes, candidateBytes) {
  return Number.isSafeInteger(totalBytes) && Number.isSafeInteger(cloudBytes) &&
    Number.isSafeInteger(candidateBytes) && totalBytes >= 0 && cloudBytes >= 0 &&
    candidateBytes > 0 &&
    totalBytes + candidateBytes + ACTIONS_CACHE_SAFETY_RESERVE <= TOTAL_ACTIONS_CACHE_BUDGET &&
    cloudBytes + candidateBytes <= CLOUD_CACHE_BUDGET;
}
async function pruneSupersededCaches(repo, token, caches, prefix, currentKey, githubOwner) {
  const superseded = caches.filter(item =>
    item.ref === "refs/heads/main" &&
    String(item.key || "").startsWith(prefix) &&
    item.key !== currentKey &&
    cacheOwnerFromKey(String(item.key || ""), githubOwner) !== null
  );
  for (const item of superseded) {
    await deleteCache(repo, token, item);
    const index = caches.indexOf(item);
    if (index >= 0) caches.splice(index, 1);
    console.log("[UMN Cloud Cache] Pruned superseded Vault-backed snapshot key=" + item.key + " size=" + Number(item.size_in_bytes || 0) + " bytes.");
  }
}

async function waitForCommittedCache(repo, token, key) {
  // GitHub Actions cache entries are not reliably restorable from the same job
  // immediately after upload. Verify the committed cache record through the
  // repository cache API instead; the next workflow run verifies payload SHA-256
  // after an actual restore.
  for(let attempt=1;attempt<=12;attempt++) {
    const current=await listCaches(repo,token);
    const match=current.find(item=>item.key===key && item.ref==="refs/heads/main");
    if(match && Number(match.size_in_bytes)>0) return match;
    if(attempt<12) await new Promise(resolve=>setTimeout(resolve,1000));
  }
  throw new Error("GitHub Actions accepted the Cloud cache upload but did not publish a committed cache record within 12 seconds: "+key);
}
function treeDigest(root) {
  const records=[];
  function walk(dir, rel="") {
    for(const entry of fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))) {
      const full=path.join(dir,entry.name), next=rel?rel+"/"+entry.name:entry.name;
      if(entry.isSymbolicLink()) throw new Error("Symbolic link found in Cloud tree: "+next);
      if(entry.isDirectory() && !transientName(entry.name)) { records.push("D\\0"+next); walk(full,next); }
      else if(entry.isFile() && !transientName(entry.name)) records.push("F\\0"+next+"\\0"+fileHash(full));
    }
  }
  walk(root);
  return sha(records.sort().join("\\n"));
}
async function cacheOne(source,key,expectedHash,isFolder,token,repo,caches,prefix) {
 const label=isFolder?"complete folder tree":"file";
 const githubOwner=String(repo).split("/")[0];
 if(!cacheInventoryAvailable){console.log("[UMN Cloud Cache] SKIPPED "+label+": cache inventory unavailable; Admin-Vault remains authoritative.");progressDone++;reportProgress("Actions cache API unavailable; snapshot remains in Admin-Vault",key,{status:"running",cache_skipped:true});return false;}
 const existing=caches.find(x=>x.key===key&&x.ref==="refs/heads/main"&&Number(x.size_in_bytes)>0);
 if(existing){console.log("[UMN Cloud Cache] RECOGNIZED "+label+": "+key+" (cache "+existing.id+")");progressDone++;reportProgress("Recognized existing immutable cache without downloading it",key,{cache_id:existing.id});return true;}
 const candidateBytes=cacheObjectBytes(source);
 let usedBytes=caches.reduce((sum,item)=>sum+Math.max(0,Number(item.size_in_bytes)||0),0);
 let cloudBytes=caches.reduce((sum,item)=>sum+(cacheOwnerFromKey(String(item.key||""),githubOwner)!==null?Math.max(0,Number(item.size_in_bytes)||0):0),0);
 if(!cacheBudgetAllows(usedBytes,cloudBytes,candidateBytes)){
  // Preserve historical snapshots while the repository is within budget. Only
  // supersede this object's old versions when a new verified snapshot needs room.
  try{await pruneSupersededCaches(repo,token,caches,prefix,key,githubOwner);}
  catch(error){cacheInventoryAvailable=false;console.log("[UMN Cloud Cache] WARNING: superseded-cache cleanup failed; skipping optional snapshot. Admin-Vault remains authoritative. "+String(error&&error.message||error));progressDone++;reportProgress("Cache cleanup failed; snapshot remains in Admin-Vault",key,{status:"running",cache_skipped:true});return false;}
  if(!cacheInventoryAvailable){console.log("[UMN Cloud Cache] SKIPPED "+label+": unable to verify cache cleanup; Admin-Vault remains authoritative.");progressDone++;reportProgress("Cache cleanup could not be verified; snapshot remains in Admin-Vault",key,{status:"running",cache_skipped:true});return false;}
  usedBytes=caches.reduce((sum,item)=>sum+Math.max(0,Number(item.size_in_bytes)||0),0);
  cloudBytes=caches.reduce((sum,item)=>sum+(cacheOwnerFromKey(String(item.key||""),githubOwner)!==null?Math.max(0,Number(item.size_in_bytes)||0):0),0);
 }
 if(!cacheBudgetAllows(usedBytes,cloudBytes,candidateBytes)){
  const reason=cloudBytes+candidateBytes>CLOUD_CACHE_BUDGET?"Cloud snapshot allocation would exceed 1.5 GB":"Repository cache allocation would exceed the 9 GB free-tier budget";
  console.log("[UMN Cloud Cache] SKIPPED "+label+": "+key+" ("+reason+"; used="+usedBytes+", cloud="+cloudBytes+", candidate="+candidateBytes+"). Admin-Vault remains authoritative.");
  progressDone++;reportProgress("Snapshot retained in Admin-Vault; optional Actions-cache copy skipped by budget",key,{status:"running",cache_skipped:true});
  return false;
 }
 const work=path.join(process.env.GITHUB_WORKSPACE||process.cwd(),".umn-cloud-cache-work",sha(key));
 fs.rmSync(work,{recursive:true,force:true});fs.mkdirSync(work,{recursive:true});
 const item=path.join(work,"item");
 try{
  fs.mkdirSync(item);const payload=path.join(item,isFolder?"tree":"payload");
  if(isFolder)copyCloudTree(source,payload);else fs.copyFileSync(source,payload);
  fs.writeFileSync(path.join(item,".umn-cache-manifest.json"),JSON.stringify({schema:1,sha256:expectedHash,kind:isFolder?"folder":"file"}));
  try{
   const id=await saveCache([item],key);if(typeof id!=="number"||id<0)throw new Error("Cache upload was not confirmed: "+key);
   const committed=await waitForCommittedCache(repo,token,key);
   const staged=path.join(item,isFolder?"tree":"payload");
   if((isFolder?treeDigest(staged):fileHash(staged))!==expectedHash)throw new Error("Staged cache SHA-256 mismatch: "+key);
   caches.push(committed);
   console.log("[UMN Cloud Cache] CREATED "+label+": "+key+" (cache "+committed.id+", payload "+candidateBytes+" bytes)");progressDone++;
   reportProgress("New immutable cache committed and verified",key,{cache_id:committed.id});
   return true;
  }catch(error){
   if(String(error&&error.message||error).includes("Staged cache SHA-256 mismatch"))throw error;
   cacheInventoryAvailable=false;
   console.log("[UMN Cloud Cache] WARNING: optional cache upload/verification failed; further cache writes are disabled for this checkpoint. Admin-Vault remains authoritative. "+String(error&&error.message||error));
   progressDone++;reportProgress("Optional Actions cache upload failed; Vault data remains authoritative",key,{status:"running",cache_skipped:true});
   return false;
  }
 }finally{fs.rmSync(work,{recursive:true,force:true});}
}



function trackedUserPaths(dataDir,userId) {
 const prefix="users/"+userId+"/";
 const raw=execFileSync("git",["-C",dataDir,"ls-files","-z","--",prefix],{encoding:"utf8",maxBuffer:64*1024*1024});
 return [...new Set(raw.split("\0").filter(p=>p.startsWith(prefix)).map(p=>p.slice(prefix.length)).filter(Boolean))].sort();
}
function readVaultFile(dataDir,root,userId,rel) {
 const full=path.join(root,...rel.split("/"));
 if(fs.existsSync(full)){const st=fs.lstatSync(full);if(st.isSymbolicLink()||!st.isFile())throw new Error("Unsafe UMN Cloud file: "+userId+"/"+rel);return fs.readFileSync(full);}
 try {
  return execFileSync("git",["-C",dataDir,"show",":"+("users/"+userId+"/"+rel)],{encoding:null,maxBuffer:64*1024*1024});
 } catch(error) {
  const detail=Buffer.isBuffer(error.stderr)?error.stderr.toString("utf8"):String(error.message||"");
  // A file can be moved to trash or removed between a directory scan and
  // materialization. Treat that one stale path as a concurrent mutation;
  // the next coalesced snapshot will capture the committed state.
  if(detail.includes("does not exist (neither on disk nor in the index)"))return null;
  throw error;
 }
}
function buildTrackedFolder(dataDir,root,userId,folderRel,trackedPaths,destination) {
 fs.rmSync(destination,{recursive:true,force:true});fs.mkdirSync(destination,{recursive:true});let bytes=0;
 const prefix=folderRel+"/";
 for(const rel of trackedPaths){if(!rel.startsWith(prefix))continue;const inner=rel.slice(prefix.length),parts=inner.split("/");
  for(let i=1;i<parts.length;i++)fs.mkdirSync(path.join(destination,...parts.slice(0,i)),{recursive:true});
  if(transientName(parts[parts.length-1]))continue;
  const content=readVaultFile(dataDir,root,userId,rel);
  if(content===null)continue;
  const target=path.join(destination,...parts);
  fs.mkdirSync(path.dirname(target),{recursive:true});fs.writeFileSync(target,content,{mode:0o600});bytes+=content.length;
 }
 return {digest:treeDigest(destination),bytes};
}

function trackedVaultFile(dataDir,userId,rel) {
 const normalized=String(rel||"").replace(/\\/g,"/");
 if(!normalized||normalized.startsWith("/")||normalized.split("/").some(p=>!p||p==="."||p===".."))return false;
 const gitPath="users/"+userId+"/"+normalized;
 try { execFileSync("git",["-C",dataDir,"ls-files","--error-unmatch","--",gitPath],{stdio:"ignore"});return true; }
 catch{return false;}
}

function parseRegisteredUserIds(raw){if(typeof raw!=="string"||!raw.trim())throw new Error("Authoritative UMN Cloud account list is missing; refusing an unscoped cache scan.");let ids;try{ids=JSON.parse(raw);}catch{throw new Error("Invalid UMN Cloud account JSON.");}if(!Array.isArray(ids))throw new Error("UMN Cloud account list must be an array.");const out=new Set();for(const id of ids){if(typeof id!=="string"||!/^[A-Za-z0-9_-]{1,128}$/.test(id))throw new Error("Invalid UMN Cloud account ID.");out.add(id);}return out;}
function dedupeEntries(entries){const m=new Map();for(const e of entries){if(!e||!e.user_id||!["file","folder"].includes(e.kind)||typeof e.path!=="string")continue;const k=String(e.user_id)+"\0"+e.kind+"\0"+e.path,o=m.get(k);if(!o||(e.loaded===true&&o.loaded!==true)||(e.loaded===o.loaded&&Number(e.modified||0)>Number(o.modified||0)))m.set(k,e);}return [...m.values()];}
function mergeIndexEntries(existing,catalog){
 const identity=e=>String(e.user_id)+"\\0"+e.kind+"\\0"+e.path;
 const current=new Set(catalog.map(identity));
 return dedupeEntries([...existing.filter(e=>!current.has(identity(e))),...catalog]);
}
function cacheOwnerFromKey(key,owner){for(const p of ["cloud-"+owner+"-file-","cloud-"+owner+"-minecraft-hosting-","umn-cloud-file-","umn-cloud-folder-"])if(key.startsWith(p)){const id=key.slice(p.length,p.length+24);if(/^[a-f0-9]{24}$/.test(id)&&(key[p.length+24]==="-"||key.length===p.length+24))return id;}return null;}

function cacheUsage(caches,githubOwner){
 const usedBytes=caches.reduce((sum,item)=>sum+Math.max(0,Number(item.size_in_bytes)||0),0);
 const cloudBytes=caches.reduce((sum,item)=>sum+(cacheOwnerFromKey(String(item.key||""),githubOwner)!==null?Math.max(0,Number(item.size_in_bytes)||0):0),0);
 return {usedBytes,cloudBytes};
}

async function main() {
  const dataDir=path.resolve(process.env.INPUT_DATA_DIR||"");
  const repo=process.env.INPUT_REPOSITORY||"";
  const token=process.env.INPUT_TOKEN||"";
  if(!dataDir || !repo || !token) throw new Error("Cloud cache inputs are incomplete.");
  const lockPath=path.resolve(dataDir,"..","umn-cloud-cache-snapshot.lock");
  let lockFd;
  try { lockFd=fs.openSync(lockPath,"wx",0o600); }
  catch(error) {
    if(error.code!=="EEXIST") throw error;
    let active=false;
    try { const pid=Number(fs.readFileSync(lockPath,"utf8").trim()); if(pid>0) { process.kill(pid,0); active=true; } } catch {}
    if(active) { console.log("[UMN Cloud Cache] Another snapshot is already running; skipping this overlapping checkpoint."); return; }
    fs.rmSync(lockPath,{force:true});
    lockFd=fs.openSync(lockPath,"wx",0o600);
  }
  fs.writeFileSync(lockFd,String(process.pid));
  try {
  const githubOwner=String(repo).split("/")[0];
  if(!/^[A-Za-z0-9_-]{1,39}$/.test(githubOwner))throw new Error("Invalid GitHub repository owner for Cloud cache keys.");
  const registeredUserIds=parseRegisteredUserIds(process.env.UMN_CLOUD_CACHE_USER_IDS);
  const registeredOwners=new Set([...registeredUserIds].map(ownerHash));
  const requestedUserId=String(process.env.UMN_CLOUD_CACHE_USER_ID||"").trim();
  if(requestedUserId&&!registeredUserIds.has(requestedUserId))throw new Error("Requested cache account is absent from UMN Cloud Identity.");
  const usersRoot=path.join(dataDir,"users");fs.mkdirSync(usersRoot,{recursive:true});
  const indexPath=path.resolve(dataDir,"..","umn-cloud-cache-index.json");
  let existingIndexEntries=[];
  if(fs.existsSync(indexPath)){const oldIndex=JSON.parse(fs.readFileSync(indexPath,"utf8"));if(!oldIndex||!Array.isArray(oldIndex.entries))throw new Error("Existing UMN Cloud cache index is malformed; refusing destructive cleanup.");existingIndexEntries=dedupeEntries(oldIndex.entries);}
  let caches=[];
  cacheInventoryAvailable=true;
  try{caches=await listCaches(repo,token);}
  catch(error){cacheInventoryAvailable=false;console.log("[UMN Cloud Cache] WARNING: Actions cache inventory unavailable; skipping optional cache writes and cleanup. Admin-Vault remains authoritative. "+String(error&&error.message||error));}
  let fileCount=0,folderCount=0;
  const catalog=[],liveKeysByOwner=new Map();
  const diskUserIds=[...registeredUserIds].filter(id=>{if(requestedUserId&&id!==requestedUserId)return false;try{const st=fs.lstatSync(path.join(usersRoot,id));return st.isDirectory()&&!st.isSymbolicLink();}catch{return false;}});
  const accountPaths=new Map();
  for(const userId of diskUserIds){
   const paths=trackedUserPaths(dataDir,userId).filter(rel=>!rel.split("/").some(part=>part==="."||part===".."));
   const filePaths=paths.filter(rel=>!transientName(rel.split("/").pop())),dirs=new Set();
   for(const rel of paths){const parts=rel.split("/");for(let i=1;i<parts.length;i++)dirs.add(parts.slice(0,i).join("/"));}
   accountPaths.set(userId,{paths,filePaths,dirs:[...dirs].sort()});fileCount+=filePaths.length;folderCount+=dirs.size;
  }
  progressTotal=fileCount+folderCount;progressDone=0;
  reportProgress("Reconciling tracked Cloud files and complete folder trees against UMN Identity and Admin Vault");
  console.log("[UMN Cloud Cache] Identity scope: "+registeredUserIds.size+" registered account(s); processing "+diskUserIds.length+" account(s), "+fileCount+" tracked file(s), "+folderCount+" tracked folder(s).");
  const workBase=path.join(process.env.GITHUB_WORKSPACE||process.cwd(),".umn-cloud-cache-work","materialized");
  for(const userId of diskUserIds){
   const root=path.join(usersRoot,userId),owner=ownerHash(userId),{paths,filePaths,dirs}=accountPaths.get(userId),liveKeys=new Set();
   liveKeysByOwner.set(owner,liveKeys);
   const accountWork=path.join(workBase,sha(userId));fs.rmSync(accountWork,{recursive:true,force:true});fs.mkdirSync(accountWork,{recursive:true});
   try{
    for(const rel of filePaths){
     const content=readVaultFile(dataDir,root,userId,rel);
     if(content===null){console.log("[UMN Cloud Cache] Skipped a path removed during the Vault/cache handoff: "+userId+"/"+rel);progressDone++;reportProgress("Skipped a path removed during Vault reconciliation",null);continue;}
     const digest=sha(content);
     const pathId=sha("umn-cloud-file-path-v2\0"+userId+"\0"+rel).slice(0,24),versionId=sha("umn-cloud-file-version-v2\0"+userId+"\0"+rel+"\0"+digest);
     const key="cloud-"+githubOwner+"-file-"+owner+"-"+pathId+"-"+versionId+"-v2",staged=path.join(accountWork,"files",...rel.split("/"));
     fs.mkdirSync(path.dirname(staged),{recursive:true});fs.writeFileSync(staged,content,{mode:0o600});liveKeys.add(key);
     const actual=path.join(root,...rel.split("/")),loaded=fs.existsSync(actual)&&!fs.lstatSync(actual).isSymbolicLink(),modified=loaded?Math.floor(fs.statSync(actual).mtimeMs/1000):0;
     catalog.push({user_id:userId,path:rel,kind:"file",key,sha256:digest,size:content.length,modified,loaded});
     await cacheOne(staged,key,digest,false,token,repo,caches,"cloud-"+githubOwner+"-file-"+owner+"-"+pathId+"-");
    }
    for(const folderRel of dirs){
     const staged=path.join(accountWork,"folders",...folderRel.split("/")),snapshot=buildTrackedFolder(dataDir,root,userId,folderRel,paths,staged);
     const name=folderRel.split("/").pop(),pathId=sha(userId+"\0"+folderRel).slice(0,12),key="cloud-"+githubOwner+"-minecraft-hosting-"+owner+"-"+safeName(name)+"-"+pathId+"-"+snapshot.digest+"-v2";
     liveKeys.add(key);const original=path.join(root,...folderRel.split("/")),loaded=fs.existsSync(original)&&!fs.lstatSync(original).isSymbolicLink(),modified=loaded?Math.floor(fs.statSync(original).mtimeMs/1000):0;
     catalog.push({user_id:userId,path:folderRel,kind:"folder",key,sha256:snapshot.digest,size:snapshot.bytes,modified,loaded});
     await cacheOne(staged,key,snapshot.digest,true,token,repo,caches,"cloud-"+githubOwner+"-minecraft-hosting-"+owner+"-"+safeName(name)+"-"+pathId+"-");
    }
   }finally{fs.rmSync(accountWork,{recursive:true,force:true});}
   console.log("[UMN Cloud Cache] Reconciled "+owner+": "+filePaths.length+" unique file object(s), "+dirs.length+" complete folder object(s).");
  }
  let {usedBytes:usedAfterDuplicates,cloudBytes:cloudAfterDuplicates}=cacheUsage(caches,githubOwner);
  if(cacheInventoryAvailable){
   const byKey=new Map();
   for(const item of caches.filter(x=>x.ref==="refs/heads/main")){const prior=byKey.get(item.key);if(!prior||String(item.created_at||"")>String(prior.created_at||""))byKey.set(item.key,item);}
   const retainedIds=new Set([...byKey.values()].map(x=>x.id)),duplicateCaches=[],staleCaches=[];
   let preservedOrphanCaches=0;
   for(const item of caches.filter(x=>x.ref==="refs/heads/main")){
    const oldOwner=cacheOwnerFromKey(String(item.key||""),githubOwner);if(!oldOwner)continue;
    if(!registeredOwners.has(oldOwner)){preservedOrphanCaches++;continue;}
    if(requestedUserId&&oldOwner!==ownerHash(requestedUserId))continue;
    const active=liveKeysByOwner.get(oldOwner);
    // If an account directory was not restored/scanned, preserve its cache data.
    if(!active)continue;
    if(!retainedIds.has(item.id))duplicateCaches.push(item);
    else if(!active.has(item.key))staleCaches.push(item);
   }
   let deletedStaleCaches=0;
   for(const item of duplicateCaches){
    try{await deleteCache(repo,token,item);deletedStaleCaches++;const index=caches.indexOf(item);if(index>=0)caches.splice(index,1);}
    catch(error){cacheInventoryAvailable=false;console.log("[UMN Cloud Cache] WARNING: duplicate-cache cleanup failed; remaining cleanup disabled. "+String(error&&error.message||error));break;}
   }
   ({usedBytes:usedAfterDuplicates,cloudBytes:cloudAfterDuplicates}=cacheUsage(caches,githubOwner));
   if(cacheInventoryAvailable&&(usedAfterDuplicates>TOTAL_ACTIONS_CACHE_BUDGET||cloudAfterDuplicates>CLOUD_CACHE_BUDGET)){
    staleCaches.sort((a,b)=>String(a.last_accessed_at||a.created_at||"").localeCompare(String(b.last_accessed_at||b.created_at||"")));
    for(const item of staleCaches){
     try{await deleteCache(repo,token,item);deletedStaleCaches++;const index=caches.indexOf(item);if(index>=0)caches.splice(index,1);}
     catch(error){cacheInventoryAvailable=false;console.log("[UMN Cloud Cache] WARNING: stale-cache cleanup failed; remaining cleanup disabled. "+String(error&&error.message||error));break;}
     ({usedBytes:usedAfterDuplicates,cloudBytes:cloudAfterDuplicates}=cacheUsage(caches,githubOwner));
     if(usedAfterDuplicates<=TOTAL_ACTIONS_CACHE_BUDGET&&cloudAfterDuplicates<=CLOUD_CACHE_BUDGET)break;
    }
   } else if(staleCaches.length) {
    console.log("[UMN Cloud Cache] Preserved "+staleCaches.length+" historical snapshots because repository and Cloud allocations remain within budget.");
   }
   if(deletedStaleCaches)console.log("[UMN Cloud Cache] Removed "+deletedStaleCaches+" duplicate/superseded snapshots after reconciling against Admin-Vault; Git history remains the recovery source.");
   if(preservedOrphanCaches)console.log("[UMN Cloud Cache] Preserved "+preservedOrphanCaches+" cache objects belonging to accounts absent from current Identity; no orphan-account data was deleted.");
  } else {
   console.log("[UMN Cloud Cache] Skipped stale-cache cleanup because cache inventory or upload verification was unavailable.");
  }
  if(usedAfterDuplicates>TOTAL_ACTIONS_CACHE_BUDGET||cloudAfterDuplicates>CLOUD_CACHE_BUDGET)console.log("[UMN Cloud Cache] WARNING: active/orphan Cloud snapshots alone exceed the reserved allocation; new snapshots are skipped rather than exceeding the hard cap.");
  const mergedEntries=mergeIndexEntries(existingIndexEntries,catalog);
  const indexTemp=indexPath+".tmp";
  fs.writeFileSync(indexTemp,JSON.stringify({schema:1,generated_at:Math.floor(Date.now()/1000),entries:mergedEntries},null,2)+"",{mode:0o600});
  fs.renameSync(indexTemp,indexPath);
  reportProgress("Saved one immutable cache per tracked file and one complete snapshot per tracked folder",null,{status:"running",percent:98,files:fileCount,folders:folderCount});
  console.log("[UMN Cloud Cache] Complete: "+fileCount+" tracked file object(s), "+folderCount+" complete folder object(s), "+mergedEntries.length+" unique index entries. Superseded snapshots are pruned only after reconciliation with Admin-Vault; orphan-account cache objects are preserved.");
  const pidPath=path.resolve(dataDir,"..","umn-cloud-cache-bridge.pid");
  let bridgeAlive=false;
  try { const pid=Number(fs.readFileSync(pidPath,"utf8").trim()); if(pid>0) { process.kill(pid,0); bridgeAlive=true; } } catch {}
  if(!bridgeAlive) {
    if(!process.env.ACTIONS_RUNTIME_TOKEN || !(process.env.ACTIONS_RUNTIME_URL || process.env.ACTIONS_RESULTS_URL)) throw new Error("GitHub Actions runtime credentials are unavailable; the live Cloud restore bridge cannot start.");
    const tokenPath=path.resolve(dataDir,"..","umn-cloud-cache-bridge.token");
    fs.writeFileSync(tokenPath,crypto.randomBytes(32).toString("hex")+"",{mode:0o600});
    const bridgePath=path.join(__dirname,"bridge.js");
    const logPath=path.resolve(dataDir,"..","..","logs","umn-cloud-cache-bridge.log");
    fs.mkdirSync(path.dirname(logPath),{recursive:true});
    const logFd=fs.openSync(logPath,"a");
    const child=spawn(process.execPath,[bridgePath],{detached:true,stdio:["ignore",logFd,logFd],env:{...process.env,UMN_CLOUD_CACHE_BRIDGE_TOKEN_FILE:tokenPath}});
    fs.closeSync(logFd);
    child.unref();
    fs.writeFileSync(pidPath,String(child.pid)+"",{mode:0o600});
    console.log("[UMN Cloud Cache] Started detached live restore bridge (PID "+child.pid+").");
  } else {
    console.log("[UMN Cloud Cache] Existing live restore bridge is already running.");
  }
  reportProgress("All registered Cloud accounts reconciled; unique cache index committed",null,{status:"complete",percent:100});
  console.log("[UMN Cloud Cache] Cache reconciliation completed successfully.");
  } finally {
    try { fs.closeSync(lockFd); } catch {}
    fs.rmSync(lockPath,{force:true});
  }
}
if(require.main===module) main().catch(error=>{reportProgress("Cache snapshot failed",null,{status:"failed",error:String(error.message||error).slice(0,400)});console.error("::error::UMN Cloud per-object cache failed: "+(error.stack||error.message));process.exitCode=1;});
module.exports={parseRegisteredUserIds,dedupeEntries,mergeIndexEntries,cacheOwnerFromKey,trackedVaultFile,trackedUserPaths,buildTrackedFolder,cacheObjectBytes,cacheBudgetAllows,cacheUsage};
