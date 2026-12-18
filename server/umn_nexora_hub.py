"""UMN NEXORA identity authenticator and JupyterHub handlers."""
from __future__ import annotations
import base64, hashlib, hmac, json, os, sqlite3, time, secrets
from pathlib import Path
from tornado.escape import json_decode, json_encode
from tornado.web import HTTPError, authenticated
from jupyterhub.auth import Authenticator
from jupyterhub.handlers.base import BaseHandler

ROOT=Path(__file__).resolve().parents[1]
CLOUD_DB=Path(os.environ.get("UMN_CLOUD_DB_PATH",ROOT/"database"/"umn-cloud"/"umn-cloud.sqlite3"))
NEXORA_DB=Path(os.environ.get("UMN_NEXORA_DB_PATH",ROOT/"runtime"/"umn-cloud-data"/"nexora"/"nexora.sqlite3"))
PBKDF2_ROUNDS=310000
OWNER_PASSWORD=base64.b64decode(os.environ.get("UMN_DASHBOARD_PASSWORD_B64","") or b"").decode("utf-8")

def connect():
 NEXORA_DB.parent.mkdir(parents=True,exist_ok=True)
 db=sqlite3.connect(NEXORA_DB,timeout=20);db.row_factory=sqlite3.Row
 db.execute("PRAGMA journal_mode=WAL");db.execute("PRAGMA foreign_keys=ON");return db

def init_db():
 with connect() as db:
  db.executescript("""
  CREATE TABLE IF NOT EXISTS sanctions(username TEXT PRIMARY KEY,status TEXT NOT NULL,reason TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER,created_by TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,username TEXT NOT NULL,mode TEXT NOT NULL,runner_id TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,duration_ms INTEGER,output TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  """)

def account(username):
 if not CLOUD_DB.is_file():return None
 with sqlite3.connect(CLOUD_DB,timeout=15) as db:
  db.row_factory=sqlite3.Row
  return db.execute("SELECT username,email,password_salt,password_hash,status,email_verified_at FROM accounts WHERE lower(username)=lower(?) OR lower(email)=lower(?) LIMIT 1",(username,username)).fetchone()

def sanction(username):
 init_db()
 with connect() as db:row=db.execute("SELECT status,expires_at FROM sanctions WHERE username=?",(username,)).fetchone()
 if not row:return None
 if row["expires_at"] and int(row["expires_at"])<=int(time.time()):
  with connect() as db:db.execute("DELETE FROM sanctions WHERE username=?",(username,))
  return None
 return dict(row)

class UMNIdentityAuthenticator(Authenticator):
 async def authenticate(self,handler,data):
  username=str(data.get("username","")).strip();password=str(data.get("password",""))
  if not username or not password or len(password)>1024:return None
  # The existing DASHBIRD owner credential is accepted only for the reserved NEXORA admin identity.
  owner_password=OWNER_PASSWORD
  if username=="admin" and owner_password and hmac.compare_digest(password,owner_password):return "admin"
  row=account(username)
  if not row or row["status"]!="active" or not row["email_verified_at"]:return None
  salt=bytes(row["password_salt"] or b"");stored=bytes(row["password_hash"] or b"")
  if not salt or not stored:return None
  digest=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,PBKDF2_ROUNDS,dklen=32)
  if not hmac.compare_digest(digest,stored):return None
  blocked=sanction(row["username"])
  if blocked and blocked["status"] in {"suspended","banned"}:return None
  return row["username"]

class NexoraLandingHandler(BaseHandler):
 def get(self):
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:40px}main{max-width:760px;margin:6vh auto;background:#132139;padding:34px;border-radius:20px}a{display:inline-block;margin:10px 10px 10px 0;padding:12px 18px;border-radius:10px;background:#65d5c4;color:#071321;text-decoration:none;font-weight:700}.secondary{background:#263b59;color:#e5edf8}</style>
  <main><h1>UMN NEXORA</h1><p>Cloud notebooks and isolated Python execution, powered by UMN runners.</p>
  <a href='/hub/login'>Sign in</a><a href='https://signup.api.umn.internal/nexora/sign-up'>Create NEXORA account</a>
  <p><a class='secondary' href='/nexora/oneshot'>One-Shot execution</a><a class='secondary' href='/hub/admin'>Admin</a></p></main>""")

class NexoraOneShotHandler(BaseHandler):
 @authenticated
 def get(self):
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA · One-Shot</title><style>
  body{font:15px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:24px}main{max-width:1100px;margin:auto}
  textarea{width:100%;height:420px;background:#07101d;color:#d9f5e9;border:1px solid #30445f;border-radius:12px;padding:16px;font:14px/1.5 ui-monospace,monospace;box-sizing:border-box}
  button{margin:12px 0;padding:11px 18px;border:0;border-radius:9px;background:#65d5c4;color:#071321;font-weight:800}
  pre{white-space:pre-wrap;background:#07101d;padding:16px;border-radius:12px;min-height:100px}</style>
  <main><h1>UMN NEXORA · One-Shot</h1><p>Each RUN starts a new gVisor sandbox. Its container and temporary filesystem are destroyed when execution finishes.</p>
  <textarea id=code spellcheck=false>print("Hello from UMN NEXORA!")</textarea><button onclick=run()>RUN IN FRESH CONTAINER</button><pre id=output>Ready.</pre></main>
  <script>async function run(){const b=document.querySelector('button'),o=document.querySelector('#output');b.disabled=true;o.textContent='Starting isolated container…';
  try{const r=await fetch('/nexora/api/oneshot',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({code:document.querySelector('#code').value})});const d=await r.json();o.textContent=(d.stdout||'')+(d.stderr?'\\n[stderr]\\n'+d.stderr:'')+'\\nExit code: '+d.exit_code+' · '+d.duration_ms+' ms';}
  catch(e){o.textContent='Execution failed: '+e.message;}finally{b.disabled=false;}}</script>""")
 @authenticated
 async def post(self):
  data=json_decode(self.request.body or b"{}");code=str(data.get("code",""))
  if not code.strip() or len(code.encode("utf-8"))>1024*1024:raise HTTPError(400,"Code must contain 1 byte to 1 MiB.")
  from server.umn_nexora_spawner import run_oneshot
  started=int(time.time())
  try:result=await run_oneshot(self.current_user.name,code)
  except Exception as exc:raise HTTPError(503,str(exc)[:500])
  job_id=secrets.token_hex(12);init_db()
  with connect() as db:
   db.execute("INSERT INTO jobs(id,username,mode,runner_id,state,exit_code,duration_ms,output,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    (job_id,self.current_user.name,"one-shot",result["runner_id"],"completed" if result["exit_code"]==0 else "failed",result["exit_code"],result["duration_ms"],(result["stdout"]+result["stderr"])[-200000:],started))
   db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",(self.current_user.name,"oneshot.run",f"runner={result['runner_id']};exit={result['exit_code']}",started))
  result["job_id"]=job_id;self.finish(json_encode(result))

class NexoraAdminHandler(BaseHandler):
 def get(self):
  if not getattr(self.current_user,"admin",False):raise HTTPError(403)
  init_db()
  with connect() as db:
   jobs=[dict(x) for x in db.execute("SELECT id,username,mode,runner_id,state,exit_code,duration_ms,created_at FROM jobs ORDER BY created_at DESC LIMIT 100")]
   bans=[dict(x) for x in db.execute("SELECT username,status,reason,created_at,expires_at,created_by FROM sanctions ORDER BY created_at DESC")]
  self.finish("<h1>UMN NEXORA · Admin</h1><p><a href='/hub/admin'>Manage JupyterHub users and servers</a></p><h2>Recent executions</h2><pre>"+json.dumps(jobs,indent=2)+"</pre><h2>Sanctions</h2><pre>"+json.dumps(bans,indent=2)+"</pre>")

def configure(c):
 init_db()
 c.JupyterHub.authenticator_class=UMNIdentityAuthenticator
 c.JupyterHub.spawner_class="server.umn_nexora_spawner.UMNNexoraSpawner"
 c.Authenticator.allow_all=True
 c.Authenticator.admin_users={"admin"}
 c.JupyterHub.extra_handlers=[(r"/nexora$",NexoraLandingHandler),(r"/nexora/oneshot",NexoraOneShotHandler),(r"/nexora/api/oneshot",NexoraOneShotHandler),(r"/nexora/admin",NexoraAdminHandler)]
