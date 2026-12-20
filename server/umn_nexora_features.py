"""Authenticated NEXORA control APIs: session timer, live metrics, versions, jobs and project sharing."""
from __future__ import annotations
import asyncio, hashlib, json, os, re, secrets, sqlite3, time, shlex
from pathlib import Path
from tornado.escape import json_decode, json_encode
from tornado.web import HTTPError, authenticated
from server.umn_nexora_hub import BaseHandler, connect, init_db

ROOT=Path(__file__).resolve().parents[1]
DATA=Path(os.environ.get("UMN_NEXORA_DATA_DIR",ROOT/"runtime"/"umn-cloud-data"/"nexora"))
TASKS={}

def _ensure():
    init_db()
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS nexora_usage(
          id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL, sampled_at INTEGER NOT NULL,
          cpu_percent REAL NOT NULL DEFAULT 0, memory_bytes INTEGER NOT NULL DEFAULT 0,
          memory_limit_bytes INTEGER NOT NULL DEFAULT 0, session_seconds INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS idx_nexora_usage_user_time ON nexora_usage(username,sampled_at);
        CREATE TABLE IF NOT EXISTS nexora_shares(
          id TEXT PRIMARY KEY, owner TEXT NOT NULL, recipient TEXT NOT NULL,
          permission TEXT NOT NULL CHECK(permission IN ('view','edit')),
          generation TEXT NOT NULL, created_at INTEGER NOT NULL, revoked_at INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS idx_nexora_shares_recipient ON nexora_shares(recipient,revoked_at);
        CREATE TABLE IF NOT EXISTS nexora_version_pins(
          username TEXT NOT NULL, generation TEXT NOT NULL, expires_at INTEGER NOT NULL,
          PRIMARY KEY(username,generation));
        """)

def _workspace_base(username):
    from server.umn_nexora_spawner import workspace_path
    return workspace_path(username)

def _versions(username):
    base=_workspace_base(username); items=[]
    for path in base.parent.glob(base.name+".*.json"):
        if path.name==base.name+".json": continue
        try:
            manifest=json.loads(path.read_text())
            generation=str(manifest.get("generation") or "")
            if generation and re.fullmatch(r"[0-9]+-[a-f0-9]+",generation):
                items.append({"generation":generation,"created_at":int(generation.split("-",1)[0]),"size":int(manifest.get("size",0))})
        except Exception: continue
    items.sort(key=lambda x:x["created_at"],reverse=True)
    current=base.parent/(base.name+".json")
    if current.is_file():
        try:
            m=json.loads(current.read_text());g=str(m.get("generation") or "")
            if g and not any(x["generation"]==g for x in items):
                items.insert(0,{"generation":g,"created_at":int(g.split("-",1)[0]),"size":int(m.get("size",0)),"current":True})
        except Exception: pass
    return items[:100]

class NexoraControlHandler(BaseHandler):
    @authenticated
    async def get(self):
        _ensure(); user=self.current_user.name; spawner=self.current_user.spawners.get("")
        stats={"active":bool(spawner and spawner.container_id),"runner":None,"cpu_percent":None,
               "memory_bytes":0,"memory_limit_bytes":int(getattr(spawner,"allocated_memory_bytes",0) or 0),"pids":0,"workspace_bytes":0}
        if spawner and spawner.container_id and spawner.runner:
            from server.umn_nexora_spawner import command
            try:r=await asyncio.to_thread(command,spawner.runner,["docker","stats","--no-stream","--format","{{.CPUPerc}}|{{.MemUsage}}|{{.PIDs}}"],timeout=12,check=False)
            except Exception:r=None
            if r is not None and r.returncode==0:
                try:
                    cpu,mem,pids=r.stdout.decode().strip().split("|",2)
                    stats["cpu_percent"]=float(cpu.strip().rstrip("%"));stats["pids"]=int(pids.strip())
                    used,limit=mem.split("/",1)
                    def size(v):
                        v=v.strip().split()[0]; m=re.fullmatch(r"([0-9.]+)([KMGT]?i?B)",v,re.I)
                        if not m:return 0
                        n=float(m.group(1));u=m.group(2).upper()
                        return int(n*({"B":1,"KB":1000,"KIB":1024,"MB":1e6,"MIB":1048576,"GB":1e9,"GIB":1073741824,"TB":1e12,"TIB":1099511627776}.get(u,1)))
                    stats["memory_bytes"]=size(used);stats["memory_limit_bytes"]=size(limit)
                except Exception: pass
            stats["runner"]=getattr(spawner,"runner",{}).get("id")
            try:
                disk=await asyncio.to_thread(command,spawner.runner,["docker","exec",spawner.container_id,"df","-B1","--output=used","/workspace"],timeout=12,check=False)
                if disk.returncode==0:stats["workspace_bytes"]=int(disk.stdout.decode().splitlines()[-1].strip())
            except Exception:pass
        now=int(time.time())
        started=int(getattr(spawner,"session_started_at",0) or 0) if spawner else 0
        deadline=int(getattr(spawner,"session_deadline",0) or 0) if spawner else 0
        budget=int(getattr(spawner,"session_budget_seconds",300) or 300) if spawner else 300
        with connect() as db:
            db.execute("INSERT INTO nexora_usage(username,sampled_at,cpu_percent,memory_bytes,memory_limit_bytes,session_seconds) VALUES(?,?,?,?,?,?)",
                (user,now,float(stats["cpu_percent"] or 0),int(stats["memory_bytes"]),int(stats["memory_limit_bytes"]),max(0,now-started) if started else 0))
            db.execute("DELETE FROM nexora_usage WHERE username=? AND sampled_at<?",(user,now-90*86400))
            jobs=[dict(x) for x in db.execute("SELECT id,mode,state,exit_code,duration_ms,created_at FROM jobs WHERE username=? ORDER BY created_at DESC LIMIT 30",(user,))]
            shares=[dict(x) for x in db.execute("SELECT id,owner,recipient,permission,created_at FROM nexora_shares WHERE revoked_at=0 AND (owner=? OR recipient=?) ORDER BY created_at DESC LIMIT 50",(user,user))]
            day=db.execute("SELECT COUNT(*),COALESCE(SUM(duration_ms),0) FROM jobs WHERE username=? AND created_at>=?",(user,now-86400)).fetchone()
            month=db.execute("SELECT COUNT(*),COALESCE(SUM(duration_ms),0) FROM jobs WHERE username=? AND created_at>=?",(user,now-30*86400)).fetchone()
            session_day=db.execute("SELECT COALESCE(MAX(memory_bytes),0),COALESCE(AVG(cpu_percent),0),COUNT(*) FROM nexora_usage WHERE username=? AND sampled_at>=?",(user,now-86400)).fetchone()
        with connect() as db:
            timer_row=db.execute("SELECT started_at,deadline,budget_seconds FROM nexora_sessions WHERE username=? COLLATE NOCASE",(user,)).fetchone()
        if timer_row:
            started=int(timer_row["started_at"]);deadline=int(timer_row["deadline"]);budget=int(timer_row["budget_seconds"])
        payload={"username":user,"stats":stats,"timer":{"started_at":started,"deadline":deadline,"budget_seconds":budget,
            "remaining_seconds":max(0,deadline-now) if deadline else 0,"max_seconds":1800},
            "versions":_versions(user),"jobs":jobs,"shares":shares,
            "usage":{"jobs_24h":day[0],"job_ms_24h":day[1],"jobs_30d":month[0],"job_ms_30d":month[1],"peak_ram_24h":session_day[0],"avg_cpu_24h":session_day[1],"samples_24h":session_day[2]}}
        self.set_header("Cache-Control","no-store");self.finish(json_encode(payload))

    @authenticated
    async def post(self):
        _ensure(); data=json_decode(self.request.body or b"{}"); action=str(data.get("action",""))
        user=self.current_user.name; spawner=self.current_user.spawners.get("")
        if action=="extend":
            if not spawner or not spawner.container_id: raise HTTPError(409,"Nu există o sesiune activă.")
            with connect() as db:timer_row=db.execute("SELECT started_at,deadline,budget_seconds FROM nexora_sessions WHERE username=? COLLATE NOCASE",(user,)).fetchone()
            if timer_row:
                spawner.session_started_at=int(timer_row["started_at"]);spawner.session_deadline=int(timer_row["deadline"]);spawner.session_budget_seconds=int(timer_row["budget_seconds"])
            now=int(time.time()); deadline=int(getattr(spawner,"session_deadline",0) or 0)
            budget=int(getattr(spawner,"session_budget_seconds",300) or 300)
            if not deadline or now>=deadline: raise HTTPError(409,"Sesiunea a expirat; pornește una nouă.")
            if budget>=1800: raise HTTPError(409,"Ai atins limita maximă de 30 de minute.")
            add=min(300,1800-budget);spawner.session_budget_seconds=budget+add;spawner.session_deadline=deadline+add
            with connect() as db:db.execute("UPDATE nexora_sessions SET deadline=?,budget_seconds=? WHERE username=? COLLATE NOCASE",(spawner.session_deadline,spawner.session_budget_seconds,user))
            self.finish(json_encode({"ok":True,"added_seconds":add,"budget_seconds":spawner.session_budget_seconds,"deadline":spawner.session_deadline}));return
        if action=="restore":
            generation=str(data.get("generation",""))
            if not re.fullmatch(r"[0-9]+-[a-f0-9]+",generation):raise HTTPError(400,"Versiune invalidă.")
            base=_workspace_base(user);path=base.parent/(base.name+"."+generation+".json")
            if not path.is_file():raise HTTPError(404,"Versiunea nu mai există.")
            manifest=json.loads(path.read_text())
            if manifest.get("generation")!=generation or not manifest.get("parts"):raise HTTPError(400,"Manifestul versiunii este invalid.")
            if not spawner or not spawner.container_id or not spawner.runner:raise HTTPError(409,"Pornește sesiunea înainte de restaurarea versiunii.")
            from server.umn_nexora_spawner import restore, snapshot
            # Pin the selected generation while the current workspace is checkpointed.
            with connect() as db:db.execute("INSERT OR REPLACE INTO nexora_version_pins(username,generation,expires_at) VALUES(?,?,?)",(user,generation,int(time.time())+600))
            # Capture live edits since the last periodic checkpoint before restoring.
            if not await asyncio.to_thread(snapshot,spawner.runner,spawner.container_id,user):raise HTTPError(503,"Nu am putut salva starea curentă; restaurarea a fost anulată pentru a proteja datele.")
            current=base.parent/(base.name+".json");previous=current.read_bytes() if current.exists() else None
            tmp=current.with_suffix(".json.tmp");tmp.write_text(json.dumps(manifest));os.chmod(tmp,0o600);tmp.replace(current)
            try:
                await asyncio.to_thread(restore,spawner.runner,spawner.container_id,user,root_mode=bool(getattr(spawner,"root_mode",False)))
            except Exception:
                if previous is not None:
                    rollback=current.with_suffix(".json.rollback");rollback.write_bytes(previous);os.chmod(rollback,0o600);rollback.replace(current)
                    try:await asyncio.to_thread(restore,spawner.runner,spawner.container_id,user,root_mode=bool(getattr(spawner,"root_mode",False)))
                    except Exception:self.log.exception("NEXORA could not recover the pre-restore workspace after a failed version restore.")
                raise
            with connect() as db:db.execute("DELETE FROM nexora_version_pins WHERE username=? AND generation=?",(user,generation))
            spawner.last_snapshot=time.time()
            self.finish(json_encode({"ok":True,"generation":generation}));return
        if action=="share":
            recipient=str(data.get("recipient","")).strip();permission=str(data.get("permission","view"))
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,31}",recipient) or recipient.casefold()==user.casefold():raise HTTPError(400,"Destinatar invalid.")
            if permission not in ("view","edit"):raise HTTPError(400,"Permisiune invalidă.")
            from server.umn_nexora_hub import account
            recipient_account=account(recipient)
            if not recipient_account or recipient_account["status"]!="active" or int(recipient_account["email_verified_at"] or 0)<=0:raise HTTPError(404,"Contul destinatar nu există sau nu este verificat.")
            base=_workspace_base(user)
            if spawner and spawner.container_id and spawner.runner:
                from server.umn_nexora_spawner import snapshot
                if not await asyncio.to_thread(snapshot,spawner.runner,spawner.container_id,user):raise HTTPError(503,"Nu am putut salva checkpoint-ul curent; partajarea a fost anulată.")
            current=base.parent/(base.name+".json")
            if not current.is_file():raise HTTPError(409,"Nu există încă un checkpoint de partajat.")
            manifest=json.loads(current.read_text());generation=str(manifest.get("generation") or "")
            if not generation:raise HTTPError(409,"Checkpoint-ul nu are o versiune validă.")
            sid=secrets.token_urlsafe(18)
            with connect() as db:
                db.execute("INSERT INTO nexora_shares(id,owner,recipient,permission,generation,created_at) VALUES(?,?,?,?,?,?)",(sid,user,recipient,permission,generation,int(time.time())))
                db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",(user,"workspace.share",f"recipient={recipient};permission={permission};generation={generation}",int(time.time())))
            self.finish(json_encode({"ok":True,"share_id":sid,"recipient":recipient,"permission":permission,"generation":generation}));return
        if action=="revoke":
            sid=str(data.get("share_id",""))
            with connect() as db:
                cur=db.execute("UPDATE nexora_shares SET revoked_at=? WHERE id=? AND owner=? AND revoked_at=0",(int(time.time()),sid,user))
            if not cur.rowcount:raise HTTPError(404,"Partajarea nu există sau a fost deja revocată.")
            self.finish(json_encode({"ok":True}));return
        raise HTTPError(400,"Acțiune necunoscută.")

class NexoraJobsHandler(BaseHandler):
    @authenticated
    def get(self):
        _ensure()
        with connect() as db: rows=[dict(x) for x in db.execute("SELECT id,mode,state,exit_code,duration_ms,output,created_at FROM jobs WHERE username=? ORDER BY created_at DESC LIMIT 50",(self.current_user.name,))]
        self.finish(json_encode({"jobs":rows}))
    @authenticated
    async def post(self):
        _ensure();data=json_decode(self.request.body or b"{}")
        if data.get("action")=="cancel":
            jid=str(data.get("job_id",""))
            with connect() as db: row=db.execute("SELECT state FROM jobs WHERE id=? AND username=?",(jid,self.current_user.name)).fetchone()
            if not row:raise HTTPError(404,"Job-ul nu există.")
            task=TASKS.get(jid)
            if task and not task.done():task.cancel()
            with connect() as db:db.execute("UPDATE jobs SET state='cancelled' WHERE id=? AND username=? AND state IN ('queued','running')",(jid,self.current_user.name))
            self.finish(json_encode({"ok":True,"job_id":jid,"state":"cancelled"}));return
        spawner=self.current_user.spawners.get("")
        if not spawner or not spawner.container_id or not spawner.session_deadline or time.time()>=spawner.session_deadline:raise HTTPError(409,"Background Jobs necesită o sesiune NEXORA activă, cu timer în curs.")
        code=str(data.get("code",""))
        if not code.strip() or len(code.encode("utf-8"))>1024*1024:raise HTTPError(400,"Codul trebuie să aibă între 1 byte și 1 MiB.")
        jid=secrets.token_hex(12);now=int(time.time())
        with connect() as db:
            db.execute("INSERT INTO jobs(id,username,mode,runner_id,state,created_at) VALUES(?,?,?,?,?,?)",(jid,self.current_user.name,"background","pending","queued",now))
        TASKS[jid]=asyncio.create_task(self._execute(jid,self.current_user.name,code))
        self.finish(json_encode({"ok":True,"job_id":jid,"state":"queued"}))
    async def _execute(self,jid,user,code):
        from server.umn_nexora_spawner import run_oneshot
        started=time.time()
        with connect() as db:db.execute("UPDATE jobs SET state='running' WHERE id=? AND username=? AND state='queued'",(jid,user))
        try:
            result=await run_oneshot(user,code)
            state="completed" if result["exit_code"]==0 else "failed"
            with connect() as db:
                db.execute("UPDATE jobs SET runner_id=?,state=?,exit_code=?,duration_ms=?,output=? WHERE id=? AND username=?",
                    (result["runner_id"],state,result["exit_code"],result["duration_ms"],(result["stdout"]+result["stderr"])[-200000:],jid,user))
        except Exception as exc:
            with connect() as db:db.execute("UPDATE jobs SET state='failed',exit_code=1,duration_ms=?,output=? WHERE id=? AND username=?",(int((time.time()-started)*1000),str(exc)[-200000:],jid,user))
        finally:TASKS.pop(jid,None)


class NexoraShareDownloadHandler(BaseHandler):
    @authenticated
    async def get(self, share_id):
        _ensure();user=self.current_user.name
        with connect() as db:
            share=db.execute("SELECT * FROM nexora_shares WHERE id=? AND revoked_at=0",(share_id,)).fetchone()
        if not share:raise HTTPError(404,"Partajarea nu există sau a fost revocată.")
        if user.casefold() not in (share["owner"].casefold(),share["recipient"].casefold()):
            raise HTTPError(403,"Nu ai acces la acest proiect.")
        owner=share["owner"];base=_workspace_base(owner);generation=share["generation"]
        archived=base.parent/(base.name+"."+generation+".json")
        current=base.parent/(base.name+".json")
        path=archived if archived.is_file() else current
        if not path.is_file():raise HTTPError(404,"Checkpoint-ul partajat nu mai există.")
        manifest=json.loads(path.read_text())
        if manifest.get("generation")!=generation:raise HTTPError(409,"Versiunea partajată nu mai este disponibilă.")
        from server.umn_nexora_spawner import key
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        self.set_header("Content-Type","application/gzip")
        self.set_header("Content-Disposition",f'attachment; filename="nexora-{owner}-{generation}.tar.gz"')
        self.set_header("Cache-Control","no-store")
        self.set_header("X-NEXORA-Share-Permission",share["permission"])
        aes=AESGCM(key(owner));total=0
        for part in manifest.get("parts",[]):
            def decrypt_part(part=part):
                encrypted=(base.parent/part["name"]).read_bytes()
                if hashlib.sha256(encrypted).hexdigest()!=part["sha256"]:raise ValueError("Integritatea checkpoint-ului partajat nu a putut fi verificată.")
                plain=aes.decrypt(encrypted[:12],encrypted[12:],owner.encode())
                if len(plain)!=int(part["size"]):raise ValueError("Dimensiunea checkpoint-ului partajat este invalidă.")
                return plain
            try:plain=await asyncio.to_thread(decrypt_part)
            except Exception as exc:raise HTTPError(500,str(exc)) from exc
            total+=len(plain);self.write(plain);await self.flush()
        if total!=int(manifest.get("size",0)):raise HTTPError(500,"Checkpoint-ul partajat este incomplet.")
        self.finish()

def extra_handlers():
    return [(r"/nexora/api/control",NexoraControlHandler),(r"/nexora/api/jobs",NexoraJobsHandler),(r"/nexora/api/shares/([A-Za-z0-9_-]+)/download",NexoraShareDownloadHandler)]
