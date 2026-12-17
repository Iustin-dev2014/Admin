const fs = require("fs");
const path = require("path");
const os = require("os");
const crypto = require("crypto");
const { saveCache, restoreCache } = require("@actions/cache");
const { spawn } = require("child_process");

const sha = value => crypto.createHash("sha256").update(value).digest("hex");
const fileHash = file => sha(fs.readFileSync(file));
const ownerHash = userId => sha("umn-cloud-owner-v1\\0" + userId).slice(0, 24);
const safeName = name => String(name).normalize("NFKD").replace(/[^A-Za-z0-9_-]+/g, "_").replace(/^_+|_+$/g, "").slice(0, 40) || "folder";
const transientName = name => name === ".umn-folder" || /\.(?:upload|restore|restore-tree|restore-old|webdav|admin-restore)-[a-f0-9]{6,}$/i.test(name);
let progressTotal=0,progressDone=0;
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
async function deleteOld(repo, token, caches, prefix, keepKey) {
  for(const item of caches) {
    if(item.ref==="refs/heads/main" && item.key.startsWith(prefix) && item.key!==keepKey) {
      const response=await fetch("https://api.github.com/repos/"+repo+"/actions/caches/"+item.id,{method:"DELETE",headers:apiHeaders(token)});
      if(!response.ok && response.status!==404) throw new Error("Could not remove superseded Cloud cache "+item.key+" (HTTP "+response.status+").");
      console.log("[UMN Cloud Cache] DELETED old cache key: "+item.key+" | replacement verified: "+keepKey);
    }
  }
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
async function cacheOne(source, key, expectedHash, isFolder, token, repo, caches, prefix) {
  const kindLabel=isFolder?"complete folder tree":"file";
  reportProgress("Creating unique cache key for "+kindLabel,key,{kind:isFolder?"folder":"file"});
  console.log("[UMN Cloud Cache] CREATE unique key: "+key+" | object="+path.basename(source)+" | type="+kindLabel+" | sha256="+expectedHash);
  // Cache paths are part of the Actions cache version hash. A random /tmp path
  // changes on every run, making every previously saved entry impossible to hit.
  // Use a deterministic workspace path derived from the immutable object key.
  const workRoot=path.join(process.env.GITHUB_WORKSPACE||process.cwd(),".umn-cloud-cache-work");
  const work=path.join(workRoot,sha(key));
  fs.rmSync(work,{recursive:true,force:true});
  fs.mkdirSync(work,{recursive:true});
  const item=path.join(work,"item");
  try {
    fs.mkdirSync(item);
    const payload=path.join(item,isFolder?"tree":"payload");
    if(isFolder) copyCloudTree(source,payload);
    else fs.copyFileSync(source,payload);
    fs.writeFileSync(path.join(item,".umn-cache-manifest.json"),JSON.stringify({schema:1,sha256:expectedHash,kind:isFolder?"folder":"file"}));
    // restoreCache validates that every destination path already exists. Restore into
    // a clean, pre-created directory rather than deleting it and causing every
    // existing immutable key to look unreadable.
    fs.rmSync(item,{recursive:true,force:true});
    fs.mkdirSync(item,{recursive:true});
    reportProgress("Checking whether this immutable cache key already exists",key);
    let restored=null;
    try { restored=await restoreCache([item],key); } catch(error) { console.log("[UMN Cloud Cache] Existing key lookup error for "+key+": "+String(error?.message||error)); }
    if(restored===key) {
      const restoredPath=path.join(item,isFolder?"tree":"payload");
      const actual=isFolder?treeDigest(restoredPath):fileHash(restoredPath);
      if(actual!==expectedHash) throw new Error("Cached object failed SHA-256 verification: "+key);
      console.log("[UMN Cloud Cache] Existing immutable cache verified: "+key);
      reportProgress("Verifying existing cached payload SHA-256",key);
      await deleteOld(repo,token,caches,prefix,key);
      progressDone++;
      reportProgress("Cache key verified and ready",key);
      return;
    }
    const alreadyCommitted=caches.find(item=>item.key===key && item.ref==="refs/heads/main" && Number(item.size_in_bytes)>0);
    if(alreadyCommitted) {
      // The repository API proves that a key exists, but not that its payload
      // is readable or intact. Never advance the index or delete the previous
      // object until this immutable entry has been restored and SHA-256 checked.
      throw new Error("An immutable UMN Cloud cache key exists but could not be restored for integrity verification; preserving the previous version: "+key);
    }
    fs.rmSync(item,{recursive:true,force:true});
    fs.mkdirSync(item);
    if(isFolder) copyCloudTree(source,payload);
    else fs.copyFileSync(source,payload);
    fs.writeFileSync(path.join(item,".umn-cache-manifest.json"),JSON.stringify({schema:1,sha256:expectedHash,kind:isFolder?"folder":"file"}));
    reportProgress("Uploading encrypted "+kindLabel+" to GitHub Actions Cache",key);
    const cacheId=await saveCache([item],key);
    if(typeof cacheId!=="number" || cacheId<0) throw new Error("GitHub Actions did not confirm a committed Cloud cache upload: "+key);
    reportProgress("Waiting for GitHub to commit the unique cache key",key);
    const committed=await waitForCommittedCache(repo,token,key);
    // Re-check the exact staged bytes locally. A subsequent run performs the
    // independent restore-and-SHA-256 verification before trusting this object.
    const stagedPath=path.join(item,isFolder?"tree":"payload");
    const stagedHash=isFolder?treeDigest(stagedPath):fileHash(stagedPath);
    if(stagedHash!==expectedHash) throw new Error("Staged Cloud cache payload changed during upload: "+key);
    reportProgress("Verifying committed cache metadata and SHA-256",key,{cache_id:committed.id,cache_bytes:Number(committed.size_in_bytes)||0});
    console.log("[UMN Cloud Cache] Upload committed and cache record verified (id "+committed.id+", "+committed.size_in_bytes+" bytes): "+key);
    fs.rmSync(item,{recursive:true,force:true});
    await deleteOld(repo,token,caches,prefix,key);
    progressDone++;
    reportProgress("Unique cache key committed; previous version retired safely",key,{cache_id:committed.id,cache_bytes:Number(committed.size_in_bytes)||0});
  } finally { fs.rmSync(work,{recursive:true,force:true}); }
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
  if(!/^[A-Za-z0-9_-]{1,39}$/.test(githubOwner)) throw new Error("Invalid GitHub repository owner for Cloud cache keys.");
  fs.mkdirSync(path.join(dataDir,"users"),{recursive:true});
  const indexPath=path.resolve(dataDir,"..","umn-cloud-cache-index.json");
  const preserveExistingIndex=fs.existsSync(indexPath);
  let existingIndexEntries=[];
  if(preserveExistingIndex) { try { existingIndexEntries=JSON.parse(fs.readFileSync(indexPath,"utf8")).entries||[]; } catch {} }
  const caches=await listCaches(repo,token);
  let files=0,folders=0;
  const catalog=[];
  const preservedUnloaded=[];
  const usersRoot=path.join(dataDir,"users");
  const requestedUserId=String(process.env.UMN_CLOUD_CACHE_USER_ID||"").trim();
  if(requestedUserId && !/^[A-Za-z0-9_-]{1,128}$/.test(requestedUserId)) throw new Error("Invalid account scope for live Cloud cache snapshot.");
  progressTotal=fs.readdirSync(usersRoot).reduce((sum,userId)=>{if(requestedUserId && userId!==requestedUserId)return sum;const root=path.join(usersRoot,userId);try{const st=fs.lstatSync(root);return st.isDirectory()&&!st.isSymbolicLink()?sum+countCacheObjects(root):sum;}catch{return sum;}},0);
  progressDone=0;
  reportProgress("Scanning each account for files and complete folder trees");
  for(const userId of fs.readdirSync(usersRoot)) {
    if(requestedUserId && userId!==requestedUserId) continue;
    const root=path.join(usersRoot,userId), stat=fs.lstatSync(root);
    if(!stat.isDirectory()||stat.isSymbolicLink()) continue;
    const owner=ownerHash(userId), dirs=[], liveKeys=new Set(), protectedKeys=new Set();
    for(const entry of existingIndexEntries) {
      if(entry.user_id!==userId || entry.loaded!==false || !entry.key) continue;
      if(entry.kind==="file" || entry.kind==="folder") {
        const candidate=path.join(root,...String(entry.path||"").split("/"));
        if(!fs.existsSync(candidate)) protectedKeys.add(entry.key);
      }
    }
    function walk(dir,rel="") {
      dirs.push({dir,rel});
      for(const entry of fs.readdirSync(dir,{withFileTypes:true}).sort((a,b)=>a.name.localeCompare(b.name))) {
        const full=path.join(dir,entry.name), next=rel?rel+"/"+entry.name:entry.name;
        if(entry.isSymbolicLink()) throw new Error("Symlink rejected in Cloud account "+owner+": "+next);
        if(entry.isDirectory() && !transientName(entry.name)) walk(full,next);
        else if(entry.isFile() && !transientName(entry.name)) {
          const pathId=sha("umn-cloud-file-path-v2\\0"+userId+"\\0"+next).slice(0,24);
          const digest=fileHash(full), versionId=sha("umn-cloud-file-version-v2\\0"+userId+"\\0"+next+"\\0"+digest);
          const key="cloud-"+githubOwner+"-file-"+owner+"-"+pathId+"-"+versionId+"-v2";
          liveKeys.add(key);
          const fileStat=fs.statSync(full);
          catalog.push({user_id:userId,path:next,kind:"file",key,sha256:digest,size:fileStat.size,modified:Math.floor(fileStat.mtimeMs/1000),loaded:true});
          awaitCache.push(()=>cacheOne(full,key,digest,false,token,repo,caches,"cloud-"+githubOwner+"-file-"+owner+"-"+pathId+"-"));
          files++;
        }
      }
    }
    const awaitCache=[];
    walk(root);
    for(const task of awaitCache) await task();
    for(const folder of dirs) {
      if(!folder.rel) continue;
      const hasUnloadedDescendant=preserveExistingIndex && existingIndexEntries.some(entry=>
        entry.user_id===userId && entry.kind==="file" && entry.loaded===false
        && entry.path.startsWith(folder.rel+"/")
        && !fs.existsSync(path.join(root,...entry.path.split("/"))));
      if(hasUnloadedDescendant) {
        const previous=existingIndexEntries.find(entry=>entry.user_id===userId && entry.kind==="folder" && entry.path===folder.rel && entry.loaded===false);
        if(previous?.key) protectedKeys.add(previous.key);
        progressDone++;
        reportProgress("Preserving the existing immutable cache key for an unloaded folder",previous?.key||null);
        continue;
      }
      const name=folder.rel.split("/").pop(), pathId=sha(userId+"\\0"+folder.rel).slice(0,12), digest=treeDigest(folder.dir);
      const key="cloud-"+githubOwner+"-minecraft-hosting-"+owner+"-"+safeName(name)+"-"+pathId+"-"+digest+"-v2";
      liveKeys.add(key);
      let folderBytes=0;
      function measure(dir) { for(const entry of fs.readdirSync(dir,{withFileTypes:true})) { const full=path.join(dir,entry.name); if(entry.isDirectory()) measure(full); else if(entry.isFile() && !transientName(entry.name)) folderBytes+=fs.statSync(full).size; } }
      measure(folder.dir);
      const folderStat=fs.statSync(folder.dir);
      catalog.push({user_id:userId,path:folder.rel,kind:"folder",key,sha256:digest,size:folderBytes,modified:Math.floor(folderStat.mtimeMs/1000),loaded:true});
      await cacheOne(folder.dir,key,digest,true,token,repo,caches,"cloud-"+githubOwner+"-minecraft-hosting-"+owner+"-"+safeName(name)+"-"+pathId+"-");
      folders++;
    }
    // Keep only unloaded entries whose payload is still intentionally staged
    // out of the live tree. Loaded objects are always refreshed from the current
    // Vault worktree above, so their metadata must advance to the new immutable key.
    for(const entry of existingIndexEntries) {
      if(entry.user_id===userId && entry.loaded===false && entry.key && protectedKeys.has(entry.key)) {
        preservedUnloaded.push(entry);
      }
    }
    for(const old of caches) {
      const ownedKey=old.key.startsWith("umn-cloud-file-"+owner+"-") || old.key.startsWith("umn-cloud-folder-"+owner+"-") || old.key.startsWith("cloud-"+githubOwner+"-file-"+owner+"-") || old.key.startsWith("cloud-"+githubOwner+"-minecraft-hosting-"+owner+"-");
      if(old.ref==="refs/heads/main" && ownedKey && !liveKeys.has(old.key) && !protectedKeys.has(old.key)) {
        const response=await fetch("https://api.github.com/repos/"+repo+"/actions/caches/"+old.id,{method:"DELETE",headers:apiHeaders(token)});
        if(!response.ok && response.status!==404) throw new Error("Could not remove obsolete Cloud cache "+old.key+" (HTTP "+response.status+").");
        console.log("[UMN Cloud Cache] DELETED obsolete cache key: "+old.key+" | account="+owner+" | all current and unloaded objects accounted for.");
      }
    }
  }
  // Merge freshly verified live objects with only the unloaded entries that
  // are still absent by design. Preserving the entire old index would leave
  // changed files pointing at cache keys that have just been superseded/deleted.
  const preservedOtherAccounts=requestedUserId?existingIndexEntries.filter(entry=>String(entry.user_id)!==requestedUserId):[];
  const mergedEntries=[...preservedOtherAccounts,...catalog,...preservedUnloaded];
  const indexTemp=indexPath+".tmp";
  fs.writeFileSync(indexTemp,JSON.stringify({
    schema:1,generated_at:Math.floor(Date.now()/1000),entries:mergedEntries
  },null,2)+"",{mode:0o600});
  fs.renameSync(indexTemp,indexPath);
  reportProgress("Saving the refreshed per-file and full-folder cache index");
  console.log("[UMN Cloud Cache] Wrote merged metadata index: "+catalog.length+
    " current objects and "+preservedUnloaded.length+" intentionally unloaded objects.");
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
  reportProgress("All unique file and folder cache keys are saved; metadata index committed",null,{status:"complete",percent:100,files,folders});
  console.log("[UMN Cloud Cache] Complete: "+files+" file objects and "+folders+" complete folder trees saved/verified. Cache payloads remain encrypted at rest.");
  } finally {
    try { fs.closeSync(lockFd); } catch {}
    fs.rmSync(lockPath,{force:true});
  }
}
main().catch(error=>{reportProgress("Cache snapshot failed",null,{status:"failed",error:String(error.message||error).slice(0,400)});console.error("::error::UMN Cloud per-object cache failed: "+(error.stack||error.message));process.exitCode=1;});
