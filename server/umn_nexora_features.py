"""Authenticated NEXORA control APIs: session timer, live metrics, versions, jobs and project sharing."""
from __future__ import annotations
import asyncio, base64, hashlib, json, os, re, secrets, sqlite3, time, shlex, subprocess, ipaddress, socket, threading, inspect
from pathlib import Path
from tornado.escape import json_decode, json_encode
from tornado.web import HTTPError, authenticated

PAGE_REAPER_STARTED = False

def _start_page_reaper():
    global PAGE_REAPER_STARTED
    if PAGE_REAPER_STARTED: return
    try:
        from tornado.ioloop import IOLoop
        from server.umn_nexora_pages_runtime import reap_idle_pages
        IOLoop.current().spawn_callback(reap_idle_pages)
        PAGE_REAPER_STARTED=True
    except Exception: pass

def _page_probe(host,port):
    with socket.create_connection((str(host),int(port)),timeout=2): return True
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
        CREATE TABLE IF NOT EXISTS nexora_page_tokens(
          username TEXT PRIMARY KEY COLLATE NOCASE, token_hash TEXT NOT NULL,
          container_ip TEXT NOT NULL, host_port INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS nexora_pages(
          subdomain TEXT PRIMARY KEY COLLATE NOCASE, username TEXT NOT NULL,
          container_ip TEXT NOT NULL, port INTEGER NOT NULL, public INTEGER NOT NULL DEFAULT 1,
          active INTEGER NOT NULL DEFAULT 0, updated_at INTEGER NOT NULL,
          access_mode TEXT NOT NULL DEFAULT 'public', password_salt BLOB, password_hash BLOB,
          wake_on_request INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS idx_nexora_pages_owner ON nexora_pages(username);
        CREATE TABLE IF NOT EXISTS nexora_page_runtime(subdomain TEXT PRIMARY KEY COLLATE NOCASE,username TEXT NOT NULL,runner_id TEXT NOT NULL,runner_kind TEXT NOT NULL,runner_ip TEXT NOT NULL,container_id TEXT NOT NULL,network_name TEXT NOT NULL,bridge TEXT NOT NULL,subnet TEXT NOT NULL,container_ip TEXT NOT NULL,host_port INTEGER NOT NULL,last_accessed INTEGER NOT NULL);
        """)
        if "active" not in {r[1] for r in db.execute("PRAGMA table_info(nexora_pages)")}:
            db.execute("ALTER TABLE nexora_pages ADD COLUMN active INTEGER NOT NULL DEFAULT 0")
        if "host_port" not in {r[1] for r in db.execute("PRAGMA table_info(nexora_page_tokens)")}:
            db.execute("ALTER TABLE nexora_page_tokens ADD COLUMN host_port INTEGER NOT NULL DEFAULT 0")
        page_columns={r[1] for r in db.execute("PRAGMA table_info(nexora_pages)")}
        if "start_command" not in page_columns: db.execute("ALTER TABLE nexora_pages ADD COLUMN start_command TEXT")
        for column,definition in (("access_mode","TEXT NOT NULL DEFAULT 'public'"),("password_salt","BLOB"),("password_hash","BLOB"),("wake_on_request","INTEGER NOT NULL DEFAULT 0")):
            if column not in page_columns:db.execute(f"ALTER TABLE nexora_pages ADD COLUMN {column} {definition}")
        # Backfill the previous SDK behavior: it could store a password while
        # leaving public=1/access_mode=public because public defaulted to True.
        # Such rows must become protected immediately after this migration.
        db.execute("UPDATE nexora_pages SET access_mode='password',public=0 WHERE password_hash IS NOT NULL AND length(password_hash)=32 AND access_mode='public'")
        db.execute("UPDATE nexora_pages SET access_mode='login' WHERE public=0 AND password_hash IS NULL AND access_mode='public'")

def _page_access_policy(public: bool, password: str | None) -> tuple[str, bool]:
    """Return the effective access mode and whether the page is truly public."""
    if password is not None:
        return "password", False
    return ("public", True) if public else ("login", False)


def _effective_page_access_mode(page) -> str:
    """Resolve legacy page rows safely; a stored password always wins over public=True."""
    mode=str(page["access_mode"] or "public")
    if page["password_hash"] and mode=="public":
        return "password"
    if mode=="public" and int(page["public"] or 0)!=1:
        return "login"
    return mode


def _verify_page_password(candidate: str, salt, stored_hash) -> bool:
    """Verify a Pages password using the same PBKDF2 parameters used at publish time."""
    if not isinstance(candidate, str) or not candidate or len(candidate) > 256:
        return False
    salt=bytes(salt or b""); stored=bytes(stored_hash or b"")
    if len(salt)!=16 or len(stored)!=32:
        return False
    digest=hashlib.pbkdf2_hmac("sha256",candidate.encode("utf-8"),salt,310000,dklen=32)
    return secrets.compare_digest(digest,stored)


def _workspace_base(username):
    from server.umn_nexora_spawner import workspace_path
    return workspace_path(username)

class NexoraAPIHandler(BaseHandler):
    """JSON-only error/auth contract for NEXORA Center fetch APIs."""
    def set_default_headers(self):
        # Successful API responses must be labelled JSON too; Tornado otherwise
        # defaults string bodies to text/html even when the body is JSON.
        self.set_header("Content-Type","application/json; charset=utf-8")
        self.set_header("Cache-Control","no-store")
        self.set_header("X-Content-Type-Options","nosniff")

    def write_error(self, status_code, **kwargs):
        exc_info=kwargs.get("exc_info")
        message="NEXORA API request failed."
        if exc_info and exc_info[1] is not None:
            exc=exc_info[1]
            message=getattr(exc,"log_message",None) or getattr(exc,"reason",None) or str(exc) or message
        self.set_status(status_code)
        self.set_header("Content-Type","application/json; charset=utf-8")
        self.set_header("Cache-Control","no-store")
        if not self._finished:
            self.finish(json_encode({"ok":False,"error":str(message)[:2000],"status":status_code}))

    def check_xsrf_cookie(self):
        # The bearer token is validated asynchronously by require_user() in
        # the handler. XSRF validation itself is synchronous in Tornado and
        # must never touch JupyterHub's async current_user property.
        if self.request.headers.get("X-NEXORA-Pages-Token"):
            return
        super().check_xsrf_cookie()

    async def require_user(self):
        # JupyterHub 5 resolves current_user asynchronously. Accessing the
        # property before get_current_user() completes raises:
        # "Must call async get_current_user first!".
        current=self.get_current_user()
        user=await current if inspect.isawaitable(current) else current
        if user:return user
        # Notebook SDK requests use the session-scoped bearer token injected
        # into that user's isolated container; it cannot select another user.
        token=str(self.request.headers.get("X-NEXORA-Pages-Token","")).strip()
        if token and len(token)<=256:
            digest=hashlib.sha256(token.encode("utf-8")).hexdigest()
            with connect() as db:
                row=db.execute("SELECT username,host_port FROM nexora_page_tokens WHERE token_hash=?",(digest,)).fetchone()
            if row and int(row["host_port"] or 0)>0:
                # JupyterHub BaseHandler.find_user() resolves the ORM user
                # into the Hub User wrapper. settings["hub"].users is not a
                # username-keyed mapping, so indexing it by name rejects valid
                # notebook bearer tokens and breaks SDK control/jobs calls.
                user=self.find_user(row["username"])
                if user:return user
        raise HTTPError(401,"Sesiunea UMN a expirat sau tokenul NEXORA nu mai este activ.")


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

class NexoraControlHandler(NexoraAPIHandler):
    async def get(self):
        _ensure(); identity=await self.require_user(); user=identity.name; spawner=identity.spawners.get("")
        stats={"active":bool(spawner and spawner.container_id),"runner":None,"cpu_percent":None,
               "memory_bytes":0,"memory_limit_bytes":int(getattr(spawner,"allocated_memory_bytes",0) or 0),"pids":0,"workspace_bytes":0,
               "internet_enabled":bool(getattr(spawner,"internet_enabled",True))}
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

    async def post(self):
        _ensure(); identity=await self.require_user(); user=identity.name
        try:data=json_decode(self.request.body or b"{}")
        except Exception:raise HTTPError(400,"Request body must be valid JSON.")
        if not isinstance(data,dict):raise HTTPError(400,"Request body must be a JSON object.")
        action=str(data.get("action","")); spawner=identity.spawners.get("")
        if action=="internet":
            enabled=data.get("enabled")
            if not isinstance(enabled,bool):raise HTTPError(400,"enabled must be true or false.")
            if not spawner or not spawner.container_id or not spawner.runner or not all((spawner.bridge,spawner.subnet,spawner.container_ip)):
                raise HTTPError(409,"Pornește o sesiune NEXORA înainte de a modifica accesul la internet.")
            from server.umn_nexora_spawner import firewall
            try:
                await asyncio.to_thread(firewall,spawner.runner,user,spawner.bridge,spawner.subnet,spawner.container_ip,True,enabled)
            except Exception as exc:
                raise HTTPError(503,"Nu am putut aplica politica de rețea la nivelul firewall-ului runnerului; starea anterioară a fost păstrată.") from exc
            spawner.internet_enabled=enabled
            self.finish(json_encode({"ok":True,"internet_enabled":enabled}))
            return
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
            await asyncio.to_thread(snapshot,spawner.runner,spawner.container_id,user)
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
                await asyncio.to_thread(snapshot,spawner.runner,spawner.container_id,user)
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

class NexoraJobsHandler(NexoraAPIHandler):
    async def get(self):
        _ensure(); user=await self.require_user()
        with connect() as db: rows=[dict(x) for x in db.execute("SELECT id,mode,state,exit_code,duration_ms,output,created_at FROM jobs WHERE username=? ORDER BY created_at DESC LIMIT 50",(user.name,))]
        self.finish(json_encode({"jobs":rows}))
    async def post(self):
        _ensure();user=await self.require_user()
        try:data=json_decode(self.request.body or b"{}")
        except Exception:raise HTTPError(400,"Request body must be valid JSON.")
        if not isinstance(data,dict):raise HTTPError(400,"Request body must be a JSON object.")
        if data.get("action")=="cancel":
            jid=str(data.get("job_id",""))
            with connect() as db: row=db.execute("SELECT state FROM jobs WHERE id=? AND username=?",(jid,user.name)).fetchone()
            if not row:raise HTTPError(404,"Job-ul nu există.")
            task=TASKS.get(jid)
            if task and not task.done():task.cancel()
            with connect() as db:db.execute("UPDATE jobs SET state='cancelled' WHERE id=? AND username=? AND state IN ('queued','running')",(jid,user.name))
            self.finish(json_encode({"ok":True,"job_id":jid,"state":"cancelled"}));return
        spawner=user.spawners.get("")
        if not spawner or not spawner.container_id or not spawner.session_deadline or time.time()>=spawner.session_deadline:raise HTTPError(409,"Background Jobs necesită o sesiune NEXORA activă, cu timer în curs.")
        code=str(data.get("code",""))
        if not code.strip() or len(code.encode("utf-8"))>1024*1024:raise HTTPError(400,"Codul trebuie să aibă între 1 byte și 1 MiB.")
        jid=secrets.token_hex(12);now=int(time.time())
        with connect() as db:
            db.execute("INSERT INTO jobs(id,username,mode,runner_id,state,created_at) VALUES(?,?,?,?,?,?)",(jid,user.name,"background","pending","queued",now))
        TASKS[jid]=asyncio.create_task(self._execute(jid,user.name,code))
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

class NexoraPagesAuthHandler(BaseHandler):
    """Nginx auth_request endpoint; wakes configured isolated Pages containers."""
    async def get(self):
        _start_page_reaper()
        host=str(self.request.headers.get("X-Original-Host","")).split(":",1)[0].strip().lower()
        match=re.fullmatch(r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)\.pages\.umn\.internal",host)
        if not match: raise HTTPError(404,"Unknown NEXORA Pages hostname.")
        slug=match.group(1); _ensure()
        with connect() as db:
            page=db.execute("SELECT username,public,access_mode,password_salt,password_hash,wake_on_request,start_command,active,container_ip,port FROM nexora_pages WHERE subdomain=? COLLATE NOCASE",(slug,)).fetchone()
        if not page: raise HTTPError(404,"NEXORA Page does not exist.")
        # Authenticate before starting a runner so unauthenticated requests cannot consume compute.
        access_mode=_effective_page_access_mode(page)
        if access_mode=="login":
            current=self.get_current_user()
            identity=await current if inspect.isawaitable(current) else current
            if not identity:
                self.set_header("X-NEXORA-Auth-Mode","login")
                raise HTTPError(401,"UMN NEXORA sign-in required.")
        elif access_mode=="password":
            self.set_header("X-NEXORA-Auth-Mode","password")
            auth=str(self.request.headers.get("Authorization",""))
            valid=False
            if auth.startswith("Basic "):
                try:
                    raw=base64.b64decode(auth[6:],validate=True).decode("utf-8")
                    _,candidate=raw.split(":",1)
                    valid=_verify_page_password(candidate,page["password_salt"],page["password_hash"])
                except Exception: pass
            if not valid:
                self.set_header("WWW-Authenticate",'Basic realm="UMN NEXORA Page", charset="UTF-8"')
                raise HTTPError(401,"Page password required.")
        elif access_mode!="public":
            raise HTTPError(403,"NEXORA Page has an unsupported access policy.")
        if not int(page["active"] or 0):
            if not int(page["wake_on_request"] or 0) or not page["start_command"]:
                raise HTTPError(404,"NEXORA Page is not active.")
            try:
                from server.umn_nexora_pages_runtime import start_page
                backend_host,backend_port=await asyncio.to_thread(start_page,page["username"],slug,page["start_command"])
                page_backend=str(backend_host)+":"+str(backend_port)
            except Exception as exc:
                raise HTTPError(503,"NEXORA Wake-on-Request could not start this page: "+str(exc)[:1000]) from exc
        else:
            with connect() as db:
                runtime=db.execute("SELECT 1 FROM nexora_page_runtime WHERE subdomain=? COLLATE NOCASE",(slug,)).fetchone()
            if runtime:
                try:
                    await asyncio.to_thread(_page_probe,page["container_ip"],page["port"])
                except OSError:
                    try:
                        from server.umn_nexora_pages_runtime import stop_page,start_page
                        await asyncio.to_thread(stop_page,slug)
                        backend_host,backend_port=await asyncio.to_thread(start_page,page["username"],slug,page["start_command"])
                        page_backend=str(backend_host)+":"+str(backend_port)
                    except Exception as exc:
                        raise HTTPError(503,"NEXORA Page process stopped and could not be restarted: "+str(exc)[:800]) from exc
                else:
                    with connect() as db:
                        db.execute("UPDATE nexora_page_runtime SET last_accessed=? WHERE subdomain=? COLLATE NOCASE",(int(time.time()),slug))
                    page_backend=str(page["container_ip"])+":"+str(int(page["port"]))
            else:
                page_backend=str(page["container_ip"])+":"+str(int(page["port"]))
        self.set_header("X-NEXORA-Page-Backend",page_backend)
        self.set_status(204); self.finish()

def issue_pages_token(username, runner_host):
    """Issue a session-scoped bearer token for the user's in-container Pages SDK."""
    _ensure()
    token=secrets.token_urlsafe(32)
    digest=hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        db.execute("INSERT INTO nexora_page_tokens(username,token_hash,container_ip,host_port,updated_at) VALUES(?,?,?,0,?) "
                   "ON CONFLICT(username) DO UPDATE SET token_hash=excluded.token_hash,container_ip=excluded.container_ip,host_port=0,updated_at=excluded.updated_at",
                   (username,digest,str(ipaddress.ip_address(runner_host)),int(time.time())))
        # Keep published hostnames stable when a user's notebook container is
        # recreated on another runner; the route follows the current session.
        db.execute("UPDATE nexora_pages SET container_ip=?,active=0,updated_at=? WHERE username=? COLLATE NOCASE",
                   (str(ipaddress.ip_address(runner_host)),int(time.time()),username))
        has_pages=db.execute("SELECT 1 FROM nexora_pages WHERE username=? COLLATE NOCASE LIMIT 1",(username,)).fetchone() is not None
    if has_pages:
        _write_pages_map()
    return token


def set_pages_endpoint(username, runner_host, host_port, subdomain=None):
    _ensure()
    host=str(ipaddress.ip_address(runner_host))
    port=int(host_port)
    if not 1<=port<=65535:raise ValueError("Invalid NEXORA Pages host port.")
    with connect() as db:
        if not subdomain:
            db.execute("UPDATE nexora_page_tokens SET container_ip=?,host_port=?,updated_at=? WHERE username=? COLLATE NOCASE",
                       (host,port,int(time.time()),username))
        if subdomain:
            db.execute("UPDATE nexora_pages SET container_ip=?,port=?,active=1,updated_at=? WHERE username=? COLLATE NOCASE AND subdomain=? COLLATE NOCASE",
                       (host,port,int(time.time()),username,subdomain))
        else:
            db.execute("UPDATE nexora_pages SET container_ip=?,port=?,active=CASE WHEN wake_on_request=1 THEN 0 ELSE 1 END,updated_at=? WHERE username=? COLLATE NOCASE AND subdomain NOT IN (SELECT subdomain FROM nexora_page_runtime)",
                       (host,port,int(time.time()),username))
        has_pages=db.execute("SELECT 1 FROM nexora_pages WHERE username=? COLLATE NOCASE LIMIT 1",(username,)).fetchone()


def _write_pages_map():
    _ensure()
    with connect() as db:
        rows=list(db.execute("SELECT subdomain,container_ip,port FROM nexora_pages WHERE active=1 ORDER BY subdomain"))
    lines=["# Managed by UMN NEXORA. Do not edit by hand.",
           "map $host $umn_nexora_page_backend {","    default \"\";"]
    for row in rows:
        slug=str(row["subdomain"])
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",slug):continue
        ip=str(ipaddress.ip_address(row["container_ip"]))
        port=int(row["port"])
        if not 1024<=port<=65535:continue
        lines.append(f'    "{slug}.pages.umn.internal" "{ip}:{port}";')
    lines.append("}")
    target=Path("/etc/nginx/conf.d/umn-nexora-pages-map.conf")
    temporary=Path("/tmp/umn-nexora-pages-map.conf")
    temporary.write_text("\n".join(lines)+"\n",encoding="utf-8")
    install=subprocess.run(["sudo","install","-m","0644",str(temporary),str(target)],text=True,capture_output=True)
    temporary.unlink(missing_ok=True)
    if install.returncode:
        raise RuntimeError("Could not install the NEXORA Pages Nginx map: "+(install.stderr or install.stdout)[-1200:])
    check=subprocess.run(["sudo","nginx","-t"],text=True,capture_output=True)
    if check.returncode:
        raise RuntimeError("NEXORA Pages Nginx configuration validation failed: "+(check.stderr or check.stdout)[-1800:])
    reload_result=subprocess.run(["sudo","systemctl","reload","nginx"],text=True,capture_output=True)
    if reload_result.returncode:
        raise RuntimeError("NEXORA Pages Nginx reload failed: "+(reload_result.stderr or reload_result.stdout)[-1200:])
    return len(rows)


def deactivate_pages(username):
    """Stop routing published hostnames when the notebook session ends."""
    _ensure()
    with connect() as db:
        now=int(time.time())
        changed=db.execute("UPDATE nexora_pages SET active=0,updated_at=? WHERE username=? COLLATE NOCASE AND active=1 AND subdomain NOT IN (SELECT subdomain FROM nexora_page_runtime)",
                           (now,username)).rowcount
        # A copied session token must stop working as soon as the notebook ends.
        db.execute("UPDATE nexora_page_tokens SET host_port=0,updated_at=? WHERE username=? COLLATE NOCASE",(now,username))
    if changed:
        try:_write_pages_map()
        except Exception:
            # Session shutdown must still checkpoint and stop the container;
            # a stale route returns 502 rather than exposing another user's data.
            pass
    return changed


class NexoraPagesHandler(NexoraAPIHandler):
    def check_xsrf_cookie(self):
        # The Pages SDK authenticates with a per-session bearer secret injected
        # only into the user's isolated notebook container. _identity() verifies
        # its SHA-256 digest before any state-changing operation.
        if not self.request.headers.get("X-NEXORA-Pages-Token"):
            raise HTTPError(403,"NEXORA Pages session token is required.")

    def _identity(self):
        token=str(self.request.headers.get("X-NEXORA-Pages-Token","")).strip()
        if not token or len(token)>256:raise HTTPError(401,"NEXORA Pages session token is missing or invalid.")
        digest=hashlib.sha256(token.encode("utf-8")).hexdigest()
        with connect() as db:
            row=db.execute("SELECT username,container_ip,host_port FROM nexora_page_tokens WHERE token_hash=?",(digest,)).fetchone()
        if not row:raise HTTPError(403,"NEXORA Pages token is not authorized.")
        if int(row["host_port"] or 0)<=0:raise HTTPError(409,"The notebook HTTP port is not ready yet.")
        return row

    def get(self):
        identity=self._identity()
        with connect() as db:
            rows=[dict(x) for x in db.execute("SELECT subdomain,port,public,access_mode,wake_on_request,updated_at FROM nexora_pages WHERE username=? COLLATE NOCASE ORDER BY subdomain",(identity["username"],))]
        self.set_header("Cache-Control","no-store")
        self.finish(json_encode({"pages":rows}))

    def post(self):
        identity=self._identity()
        try:data=json_decode(self.request.body or b"{}")
        except Exception:raise HTTPError(400,"Request body must be valid JSON.")
        if not isinstance(data,dict):raise HTTPError(400,"Request body must be a JSON object.")
        slug=str(data.get("subdomain","")).strip().lower()
        if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",slug):
            raise HTTPError(400,"Subdomain must be a DNS label containing 1–63 lowercase letters, digits or hyphens.")
        try:port=int(data.get("port",0))
        except (TypeError,ValueError):raise HTTPError(400,"Port must be an integer.")
        if port!=8080:raise HTTPError(400,"NEXORA Pages currently publishes the notebook service on container port 8080.")
        public=data.get("public",True)
        if not isinstance(public,bool):raise HTTPError(400,"public must be true or false.")
        password=data.get("password")
        if password is not None and (not isinstance(password,str) or len(password)<8 or len(password)>256):
            raise HTTPError(400,"Page password must contain between 8 and 256 characters.")
        # An explicit password always means password-protected access,
        # even when callers omit public=False (whose SDK default is True).
        access_mode,is_public=_page_access_policy(public,password)
        salt=secrets.token_bytes(16) if password else None
        password_hash=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,310000,dklen=32) if password else None
        wake_on_request=data.get("wake_on_request",False)
        if not isinstance(wake_on_request,bool):raise HTTPError(400,"wake_on_request must be true or false.")
        start_command=""
        if wake_on_request:
            try:
                from server.umn_nexora_pages_runtime import validate_command
                start_command=json.dumps(validate_command(data.get("command")))
            except (TypeError,ValueError) as exc:raise HTTPError(400,"Wake-on-Request requires a valid command (for example: python app.py): "+str(exc)) from exc
        active=True
        try:
            probe=socket.create_connection((identity["container_ip"],int(identity["host_port"])),timeout=3)
            probe.close()
        except OSError as exc:
            active=False
            if not wake_on_request:
                raise HTTPError(409,"Start your HTTP application on 0.0.0.0:8080, or enable Wake-on-Request and configure its start command.") from exc
        now=int(time.time())
        with connect() as db:
            owner=db.execute("SELECT username FROM nexora_pages WHERE subdomain=? COLLATE NOCASE",(slug,)).fetchone()
            if owner and owner["username"].casefold()!=identity["username"].casefold():
                raise HTTPError(409,"This Pages subdomain is already owned by another NEXORA account.")
            db.execute("INSERT INTO nexora_pages(subdomain,username,container_ip,port,public,active,updated_at,access_mode,password_salt,password_hash,wake_on_request,start_command) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) "
                       "ON CONFLICT(subdomain) DO UPDATE SET username=excluded.username,container_ip=excluded.container_ip,port=excluded.port,public=excluded.public,active=excluded.active,updated_at=excluded.updated_at,access_mode=excluded.access_mode,password_salt=excluded.password_salt,password_hash=excluded.password_hash,wake_on_request=excluded.wake_on_request,start_command=excluded.start_command",
                       (slug,identity["username"],identity["container_ip"],identity["host_port"],1 if is_public else 0,1 if active else 0,now,access_mode,salt,password_hash,1 if wake_on_request else 0,start_command))
        try:_write_pages_map()
        except Exception as exc:raise HTTPError(503,"Page was saved, but the HTTPS router could not be reloaded: "+str(exc)[:1200]) from exc
        url=f"https://{slug}.pages.umn.internal"
        self.set_header("Cache-Control","no-store")
        self.finish(json_encode({"ok":True,"subdomain":slug,"url":url,"port":port,"public":is_public,"access_mode":access_mode,"wake_on_request":wake_on_request,"active":active}))

    def delete(self):
        identity=self._identity()
        try:data=json_decode(self.request.body or b"{}")
        except Exception:raise HTTPError(400,"Request body must be valid JSON.")
        if not isinstance(data,dict):raise HTTPError(400,"Request body must be a JSON object.")
        slug=str(data.get("subdomain","")).strip().lower()
        try:
            from server.umn_nexora_pages_runtime import stop_page
            stop_page(slug)
        except Exception as exc:
            raise HTTPError(503,"Could not stop the published page container safely: "+str(exc)[:800]) from exc
        with connect() as db:
            cur=db.execute("DELETE FROM nexora_pages WHERE subdomain=? COLLATE NOCASE AND username=? COLLATE NOCASE",(slug,identity["username"]))
        if not cur.rowcount:raise HTTPError(404,"Page not found for this NEXORA account.")
        try:_write_pages_map()
        except Exception as exc:raise HTTPError(503,"Page removed from the database, but the HTTPS router reload failed: "+str(exc)[:1200]) from exc
        self.finish(json_encode({"ok":True,"unpublished":slug}))


class NexoraAPINotFoundHandler(NexoraAPIHandler):
    """Keep unknown NEXORA API paths JSON-shaped instead of leaking Hub HTML."""
    async def get(self, *args):
        raise HTTPError(404,"Unknown NEXORA API endpoint.")
    async def post(self, *args):
        raise HTTPError(404,"Unknown NEXORA API endpoint.")
    async def put(self, *args):
        raise HTTPError(404,"Unknown NEXORA API endpoint.")
    async def delete(self, *args):
        raise HTTPError(404,"Unknown NEXORA API endpoint.")


def extra_handlers():
    _start_page_reaper()
    return [(r"/nexora/api/control",NexoraControlHandler),(r"/nexora/api/jobs",NexoraJobsHandler),
            (r"/nexora/api/pages",NexoraPagesHandler),
            (r"/nexora/api/pages-auth",NexoraPagesAuthHandler),
            (r"/nexora/api/shares/([A-Za-z0-9_-]+)/download",NexoraShareDownloadHandler),
            (r"/nexora/api/(.*)",NexoraAPINotFoundHandler)]
