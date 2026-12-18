"""UMN NEXORA identity authenticator and JupyterHub handlers."""
from __future__ import annotations
import base64, hashlib, hmac, html, json, os, re, shutil, sqlite3, time, secrets
from pathlib import Path
from tornado.escape import json_decode, json_encode
from tornado.web import HTTPError, authenticated
from jupyterhub.auth import Authenticator
from jupyterhub.handlers.base import BaseHandler

ROOT=Path(__file__).resolve().parents[1]
NEXORA_DB=Path(os.environ.get("UMN_NEXORA_DB_PATH",ROOT/"runtime"/"umn-cloud-data"/"nexora"/"nexora.sqlite3"))
PBKDF2_ROUNDS=310000
USERNAME_RE=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
EMAIL_RE=re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_\u0060{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
MIN_PASSWORD_LENGTH=12
MAX_PASSWORD_LENGTH=256
OWNER_PASSWORD=base64.b64decode(os.environ.get("UMN_DASHBOARD_PASSWORD_B64","") or b"").decode("utf-8")

def connect():
 NEXORA_DB.parent.mkdir(parents=True,exist_ok=True)
 db=sqlite3.connect(NEXORA_DB,timeout=20);db.row_factory=sqlite3.Row
 db.execute("PRAGMA journal_mode=WAL");db.execute("PRAGMA foreign_keys=ON");return db

def init_db():
 with connect() as db:
  db.executescript("""
  CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,status TEXT NOT NULL DEFAULT 'active',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sanctions(username TEXT PRIMARY KEY,status TEXT NOT NULL,reason TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER,created_by TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,username TEXT NOT NULL,mode TEXT NOT NULL,runner_id TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,duration_ms INTEGER,output TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  """)

def account(identity):
 identity=str(identity or "").strip()
 if not identity or len(identity)>256:return None
 with connect() as db:
  return db.execute("SELECT username,email,password_salt,password_hash,status FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",(identity,identity)).fetchone()

def password_matches(row,password):
 if not row or not isinstance(password,str) or not password or len(password)>MAX_PASSWORD_LENGTH:return False
 salt=bytes(row["password_salt"] or b"");stored=bytes(row["password_hash"] or b"")
 if len(salt)!=16 or len(stored)!=32:return False
 digest=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,PBKDF2_ROUNDS,dklen=32)
 return hmac.compare_digest(digest,stored)

def create_account(username,email,password):
 username=str(username or "").strip()
 email=str(email or "").strip().lower()
 if not USERNAME_RE.fullmatch(username) or username.casefold()=="admin":
  raise ValueError("Alege un nume de utilizator de 3–32 caractere. Numele admin este rezervat.")
 if not EMAIL_RE.fullmatch(email) or len(email)>254:
  raise ValueError("Introdu o adresă de email validă.")
 if len(password)<MIN_PASSWORD_LENGTH or len(password)>MAX_PASSWORD_LENGTH:
  raise ValueError("Parola trebuie să aibă între 12 și 256 de caractere.")
 salt=secrets.token_bytes(16)
 digest=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,PBKDF2_ROUNDS,dklen=32)
 with connect() as db:
  db.execute("INSERT INTO accounts(username,email,password_salt,password_hash,status,created_at) VALUES(?,?,?,?,?,?)",
   (username,email,salt,digest,"active",int(time.time())))
 return username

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
  if not row or row["status"]!="active" or not password_matches(row,password):return None
  blocked=sanction(row["username"])
  if blocked and blocked["status"] in {"suspended","banned"}:return None
  return row["username"]

class NexoraLandingHandler(BaseHandler):
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:40px}main{max-width:760px;margin:6vh auto;background:#132139;padding:34px;border-radius:20px}a{display:inline-block;margin:10px 10px 10px 0;padding:12px 18px;border-radius:10px;background:#65d5c4;color:#071321;text-decoration:none;font-weight:700}.secondary{background:#263b59;color:#e5edf8}</style>
  <main><h1>UMN NEXORA</h1><p>Cloud notebooks and isolated Python execution, powered by UMN runners.</p>
  <a href='/hub/login'>Sign in</a><a href='/hub/nexora/sign-up'>Create NEXORA account</a>
  <p><a class='secondary' href='/hub/nexora/oneshot'>One-Shot execution</a><a class='secondary' href='/hub/nexora/account'>Account settings</a><a class='secondary' href='/hub/admin'>Admin</a></p></main>""")

class NexoraSignupHandler(BaseHandler):
 def _render_form(self,message=""):
  error=f"<p role='alert' style='color:#ffb4a8'>{html.escape(message)}</p>" if message else ""
  self.set_header("Cache-Control","no-store, max-age=0")
  self.set_header("Pragma","no-cache")
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>Create UMN NEXORA account</title><style>
  body{font:16px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:24px}
  main{max-width:620px;margin:5vh auto;background:#132139;padding:30px;border-radius:18px}
  label{display:block;margin:16px 0 6px}input{box-sizing:border-box;width:100%;padding:12px;border-radius:8px;border:1px solid #405575;background:#091426;color:#fff}
  button{margin-top:20px;padding:12px 18px;border:0;border-radius:9px;background:#65d5c4;color:#071321;font-weight:800}
  a{color:#65d5c4}</style><main><h1>Create your NEXORA account</h1>
  <p>This account is stored only in NEXORA. It does not create, modify, or require a UMN Cloud/Nextcloud account.</p>"""+error+"""
  <form method='post' action='/hub/nexora/sign-up'>"""+self.xsrf_form_html()+"""
  <label>Username</label><input name='username' minlength='3' maxlength='32' pattern='[A-Za-z0-9][A-Za-z0-9_.-]{2,31}' autocomplete='username' required>
  <label>Email address</label><input name='email' type='email' maxlength='254' autocomplete='email' required>
  <label>Password (12–256 characters)</label><input name='password' type='password' minlength='12' maxlength='256' autocomplete='new-password' required>
  <label>Confirm password</label><input name='password_confirm' type='password' minlength='12' maxlength='256' autocomplete='new-password' required>
  <label><input style='width:auto' type='checkbox' name='terms' value='yes' required> I accept the NEXORA account and acceptable-use terms.</label>
  <button type='submit'>Create NEXORA account</button></form><p><a href='/hub/login'>Already registered? Sign in</a></p></main>""")
 def get(self):
  self._render_form()
 def post(self):
  username=self.get_body_argument("username","").strip()
  email=self.get_body_argument("email","").strip().lower()
  password=self.get_body_argument("password","")
  confirm=self.get_body_argument("password_confirm","")
  if self.get_body_argument("terms","")!="yes":
   self.set_status(400);return self._render_form("You must accept the NEXORA terms.")
  if password!=confirm:
   self.set_status(400);return self._render_form("The passwords do not match.")
  try:create_account(username,email,password)
  except ValueError as exc:
   self.set_status(400);return self._render_form(str(exc))
  except sqlite3.IntegrityError:
   self.set_status(409);return self._render_form("A NEXORA account already uses this username or email. UMN Cloud/Nextcloud accounts are separate and do not cause this conflict.")
  self.redirect("/hub/login")


class NexoraAccountHandler(BaseHandler):
 @authenticated
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  username=html.escape(self.current_user.name)
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>NEXORA account settings</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:24px}
  main{max-width:640px;margin:5vh auto;background:#132139;padding:28px;border-radius:18px}
  input{padding:12px;border-radius:8px;border:1px solid #405575;background:#091426;color:#fff}
  button{padding:12px 18px;border:0;border-radius:9px;background:#a83c4c;color:white;font-weight:800}
  a{color:#65d5c4}</style><main><h1>NEXORA account</h1><p>Signed in as <b>"""+username+"""</b>.</p>
  <p>Your NEXORA identity, notebooks and account data are independent of UMN Cloud/Nextcloud.</p>
  <h2>Delete this NEXORA account</h2><p>This permanently deletes this NEXORA identity and its saved NEXORA workspace. Your UMN Cloud/Nextcloud account and files are not changed.</p>
  <form method='post' action='/hub/nexora/account'>"""+self.xsrf_form_html()+"""
  <label>Confirm with your NEXORA password</label><input name='password' type='password' autocomplete='current-password' required>
  <p><label><input type='checkbox' name='confirm' value='yes' required> I understand this permanently deletes my NEXORA account and workspace.</label></p>
  <button type='submit'>Delete NEXORA account permanently</button></form><p><a href='/hub/nexora'>Back to NEXORA</a></p></main>""")
 @authenticated
 async def post(self):
  username=self.current_user.name
  password=self.get_body_argument("password","")
  if self.get_body_argument("confirm","")!="yes":
   raise HTTPError(400,"Explicit account-deletion confirmation is required.")
  row=account(username)
  if not password_matches(row,password):
   raise HTTPError(403,"The NEXORA password is incorrect.")
  user=self.current_user
  try:
   for server_name,spawner in list(user.spawners.items()):
    if spawner.pending:
     raise HTTPError(409,"A NEXORA server operation is in progress. Wait for it to finish, then retry account deletion.")
    if spawner.active or spawner.state:
     await self.stop_single_user(user,server_name)
   self.users.delete(user.orm_user)
  except HTTPError:
   raise
  except Exception as exc:
   raise HTTPError(503,"NEXORA servers could not be stopped and removed safely; the account and workspace were preserved.") from exc
  from server.umn_nexora_spawner import workspace_path
  base=workspace_path(username)
  for item in base.parent.glob(base.name+".*"):
   if item.is_file() or item.is_symlink():item.unlink(missing_ok=True)
   elif item.is_dir():shutil.rmtree(item)
  with connect() as db:
   db.execute("DELETE FROM jobs WHERE username=?",(username,))
   db.execute("DELETE FROM sanctions WHERE username=?",(username,))
   db.execute("DELETE FROM accounts WHERE username=? COLLATE NOCASE",(username,))
   db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",
    (username,"account.delete","User requested permanent NEXORA account deletion.",int(time.time())))
  self.redirect("/hub/logout")


class NexoraOneShotHandler(BaseHandler):
 @authenticated
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA · One-Shot</title><style>
  body{font:15px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:24px}main{max-width:1100px;margin:auto}
  textarea{width:100%;height:420px;background:#07101d;color:#d9f5e9;border:1px solid #30445f;border-radius:12px;padding:16px;font:14px/1.5 ui-monospace,monospace;box-sizing:border-box}
  button{margin:12px 0;padding:11px 18px;border:0;border-radius:9px;background:#65d5c4;color:#071321;font-weight:800}
  pre{white-space:pre-wrap;background:#07101d;padding:16px;border-radius:12px;min-height:100px}</style>
  <main><h1>UMN NEXORA · One-Shot</h1><p>Each RUN starts a new gVisor sandbox. Its container and temporary filesystem are destroyed when execution finishes.</p>
  <form id='nexora-xsrf' hidden>"""+self.xsrf_form_html()+"""</form>
  <textarea id=code spellcheck=false>print("Hello from UMN NEXORA!")</textarea><button onclick=run()>RUN IN FRESH CONTAINER</button><pre id=output>Ready.</pre></main>
  <script>async function run(){const b=document.querySelector('button'),o=document.querySelector('#output');b.disabled=true;o.textContent='Starting isolated container…';
  try{const r=await fetch('/hub/nexora/api/oneshot',{method:'POST',headers:{'Content-Type':'application/json','X-XSRFToken':document.querySelector('#nexora-xsrf input[name="_xsrf"]').value},body:JSON.stringify({code:document.querySelector('#code').value})});const d=await r.json();o.textContent=(d.stdout||'')+(d.stderr?'\\n[stderr]\\n'+d.stderr:'')+'\\nExit code: '+d.exit_code+' · '+d.duration_ms+' ms';}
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
 c.JupyterHub.extra_handlers=[(r"/nexora$",NexoraLandingHandler),(r"/hub/nexora$",NexoraLandingHandler),
  (r"/hub/nexora/sign-up",NexoraSignupHandler),(r"/hub/nexora/account",NexoraAccountHandler),
  (r"/hub/nexora/oneshot",NexoraOneShotHandler),(r"/hub/nexora/api/oneshot",NexoraOneShotHandler),(r"/hub/nexora/admin",NexoraAdminHandler),
  # Legacy GET pages remain available; their forms submit to the canonical /hub/ paths where the XSRF cookie is scoped.
  (r"/nexora/sign-up",NexoraSignupHandler),(r"/nexora/account",NexoraAccountHandler),(r"/nexora/oneshot",NexoraOneShotHandler),(r"/nexora/api/oneshot",NexoraOneShotHandler),(r"/nexora/admin",NexoraAdminHandler)]
