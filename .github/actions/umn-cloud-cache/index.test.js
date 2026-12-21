"use strict";
const test=require("node:test"),assert=require("node:assert/strict");
const {parseRegisteredUserIds,dedupeEntries,mergeIndexEntries,cacheOwnerFromKey,trackedUserPaths,buildTrackedFolder}=require("./index.js");
const fs=require("node:fs"),os=require("node:os"),path=require("node:path");
const {execFileSync}=require("node:child_process");
test("authoritative account scope must exist and be valid",()=>{assert.throws(()=>parseRegisteredUserIds(""),/missing/);assert.throws(()=>parseRegisteredUserIds("{}"),/array/);assert.deepEqual([...parseRegisteredUserIds('["one","one"]')],["one"]);});
test("index deduplicates per account, kind and path",()=>{const r=dedupeEntries([{user_id:"u",kind:"file",path:"a",key:"old",loaded:false},{user_id:"u",kind:"file",path:"a",key:"new",loaded:true},{user_id:"u",kind:"folder",path:"a",key:"folder",loaded:true}]);assert.equal(r.length,2);assert.equal(r.find(x=>x.kind==="file").key,"new");});
test("cache owner parses file, folder and legacy key formats",()=>{const id="0123456789abcdef01234567";assert.equal(cacheOwnerFromKey("cloud-Iustin-dev2014-file-"+id+"-path-version-v2","Iustin-dev2014"),id);assert.equal(cacheOwnerFromKey("cloud-Iustin-dev2014-minecraft-hosting-"+id+"-Docs-path-digest-v2","Iustin-dev2014"),id);assert.equal(cacheOwnerFromKey("umn-cloud-folder-"+id+"-Docs-v1","Iustin-dev2014"),id);assert.equal(cacheOwnerFromKey("random","Iustin-dev2014"),null);});

test("snapshot scope follows only tracked Vault paths and folder snapshots include all tracked descendants",()=>{
 const root=fs.mkdtempSync(path.join(os.tmpdir(),"umn-cache-fixture-"));
 try{
  const data=path.join(root,"vault");
  const userRoot=path.join(data,"users","u");
  fs.mkdirSync(path.join(userRoot,"Documents","Nested"),{recursive:true});
  fs.writeFileSync(path.join(userRoot,"Documents","report.md"),"hello");
  fs.writeFileSync(path.join(userRoot,"Documents","Nested",".umn-folder"),"marker");
  execFileSync("git",["init","--quiet",data]);
  execFileSync("git",["-C",data,"config","user.name","UMN Cache Test"]);
  execFileSync("git",["-C",data,"config","user.email","cache-test@example.invalid"]);
  execFileSync("git",["-C",data,"add","--all"]);
  fs.writeFileSync(path.join(userRoot,"Documents","untracked.tmp"),"must not be cached");
  const tracked=trackedUserPaths(data,"u");
  assert.deepEqual(tracked,["Documents/Nested/.umn-folder","Documents/report.md"]);
  const destination=path.join(root,"snapshot");
  const snapshot=buildTrackedFolder(data,userRoot,"u","Documents",tracked,destination);
  assert.equal(fs.readFileSync(path.join(destination,"report.md"),"utf8"),"hello");
  assert.equal(fs.existsSync(path.join(destination,"Nested")),true);
  assert.equal(fs.existsSync(path.join(destination,"untracked.tmp")),false);
  assert.equal(snapshot.bytes,5);
  assert.match(snapshot.digest,/^[a-f0-9]{64}$/);
 }finally{fs.rmSync(root,{recursive:true,force:true});}
});

test("historical Cloud index entries are retained when current tracked paths change",()=>{
 const old=[
  {user_id:"deleted-account",kind:"file",path:"archive.txt",key:"old-account-cache"},
  {user_id:"u",kind:"file",path:"Documents/old.txt",key:"old-path-cache"},
  {user_id:"u",kind:"file",path:"Documents/current.txt",key:"old-current-cache",loaded:false}
 ];
 const current=[{user_id:"u",kind:"file",path:"Documents/current.txt",key:"new-current-cache",loaded:true}];
 const merged=mergeIndexEntries(old,current);
 assert.equal(merged.length,3);
 assert.ok(merged.some(x=>x.key==="old-account-cache"));
 assert.ok(merged.some(x=>x.key==="old-path-cache"));
 assert.equal(merged.find(x=>x.path==="Documents/current.txt").key,"new-current-cache");
});
test("Cloud cache engine contains no persistent cache DELETE request",()=>{
 const source=fs.readFileSync(require.resolve("./index.js"),"utf8");
 assert.doesNotMatch(source,/method\\s*:\\s*["']DELETE["']/i);
 assert.doesNotMatch(source,/deleteCacheEntries|deleteOld/);
});
