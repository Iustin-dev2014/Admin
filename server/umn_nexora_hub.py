"""UMN NEXORA identity authenticator and JupyterHub handlers."""
from __future__ import annotations
import base64, hashlib, hmac, html, json, os, re, shutil, sqlite3, time, secrets, smtplib, ssl
from email.message import EmailMessage
from urllib.parse import urlencode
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
EMAIL_CODE_ALPHABET="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
EMAIL_CODE_TTL=900
SIGNUP_HOST="signup.api.umn.internal"
SIGNUP_URL="https://signup.api.umn.internal/nexora/sign-up"
OWNER_PASSWORD=base64.b64decode(os.environ.get("UMN_DASHBOARD_PASSWORD_B64","") or b"").decode("utf-8")

def connect():
 NEXORA_DB.parent.mkdir(parents=True,exist_ok=True)
 db=sqlite3.connect(NEXORA_DB,timeout=20);db.row_factory=sqlite3.Row
 db.execute("PRAGMA journal_mode=WAL");db.execute("PRAGMA foreign_keys=ON");return db

def init_db():
 with connect() as db:
  db.executescript("""
  CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,status TEXT NOT NULL DEFAULT 'active',created_at INTEGER NOT NULL,email_verified_at INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS pending_signups(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,code_salt BLOB NOT NULL,code_hash BLOB NOT NULL,expires_at INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,send_count INTEGER NOT NULL DEFAULT 0,last_sent_at INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY,applied_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sanctions(username TEXT PRIMARY KEY,status TEXT NOT NULL,reason TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER,created_by TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,username TEXT NOT NULL,mode TEXT NOT NULL,runner_id TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,duration_ms INTEGER,output TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  """)
  if "email_verified_at" not in {r[1] for r in db.execute("PRAGMA table_info(accounts)")}:
   db.execute("ALTER TABLE accounts ADD COLUMN email_verified_at INTEGER NOT NULL DEFAULT 0")

def account(identity):
 identity=str(identity or "").strip()
 if not identity or len(identity)>256:return None
 with connect() as db:
  return db.execute("SELECT username,email,password_salt,password_hash,status,email_verified_at FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",(identity,identity)).fetchone()

def password_matches(row,password):
 if not row or not isinstance(password,str) or not password or len(password)>MAX_PASSWORD_LENGTH:return False
 salt=bytes(row["password_salt"] or b"");stored=bytes(row["password_hash"] or b"")
 if len(salt)!=16 or len(stored)!=32:return False
 digest=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,PBKDF2_ROUNDS,dklen=32)
 return hmac.compare_digest(digest,stored)

def _validate_signup(username,email,password):
 username=str(username or "").strip();email=str(email or "").strip().lower()
 if not USERNAME_RE.fullmatch(username) or username.casefold()=="admin":raise ValueError("Alege un nume de utilizator valid. Numele admin este rezervat.")
 if not EMAIL_RE.fullmatch(email) or len(email)>254:raise ValueError("Introdu o adresă de e-mail validă.")
 if not isinstance(password,str) or not MIN_PASSWORD_LENGTH<=len(password)<=MAX_PASSWORD_LENGTH:raise ValueError("Parola trebuie să aibă între 12 și 256 de caractere.")
 return username,email

def create_account(username,email,password):
 raise RuntimeError("Direct NEXORA account creation is disabled. Use create_pending_signup() and verify_pending_signup().")

def render_verification_email_html(email,code):
 e=html.escape(email,quote=True);c=html.escape(code,quote=True)
 return f"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="margin:0;background:#edf2f8;font-family:Arial,sans-serif;color:#14243b"><table width="100%" role="presentation" style="padding:30px;background:#edf2f8"><tr><td align="center"><table width="100%" role="presentation" style="max-width:620px;background:white;border-radius:22px;overflow:hidden"><tr><td style="padding:30px;background:linear-gradient(125deg,#07172d,#12395a,#087e83);color:white"><b style="letter-spacing:4px;color:#8ef0e1">UMN · NEXORA</b><div>SECURE NOTEBOOK PLATFORM</div></td></tr><tr><td style="padding:36px"><h1>Confirmă adresa ta de e-mail</h1><p>Confirmă adresa <b>{e}</b> pentru a activa contul UMN NEXORA.</p><div style="padding:26px 12px;text-align:center;background:#f0fbfa;border:1px solid #b8ece5;border-radius:16px"><div style="font-size:11px;letter-spacing:2px;color:#0f766e">CODUL TĂU DE CONFIRMARE</div><div style="font:800 25px Consolas,monospace;letter-spacing:2px;color:#0b3446;margin-top:12px;overflow-wrap:anywhere">{c}</div><div style="font-size:12px;color:#55717a;margin-top:9px">24 de caractere · litere mari, mici și cifre</div></div><p>Codul expiră în <b>15 minute</b> și poate fi folosit o singură dată.</p><div style="padding:16px;background:#fff8e9;border-left:4px solid #e6a23c">Nu ai solicitat acest cont? Ignoră mesajul. Contul nu va fi creat fără confirmare.</div><p style="font-size:12px;color:#7a8798">Mesaj automat UMN. Nu trimite parola nimănui.</p></td></tr><tr><td align="center" style="padding:18px;background:#f6f8fb;color:#8a97a8;font-size:11px">UMN NEXORA · Private Infrastructure</td></tr></table></td></tr></table></body></html>"""

def send_verification_email(email,code):
 sender=json.loads((ROOT/"database"/"mailboxes.json").read_text())["system_sender"]
 if sender.get("email")!="noreply-system@admin.umn.internal" or sender.get("email_send_enabled") is not True:raise RuntimeError("UMN system sender disabled.")
 from cryptography.hazmat.primitives import hashes,serialization
 from cryptography.hazmat.primitives.asymmetric import padding
 pem=base64.b64decode(os.environ["UMN_GH_APP_PRIVATE_KEY_B64"]);key=serialization.load_pem_private_key(pem,password=None)
 password=key.decrypt(base64.b64decode(sender["password_ciphertext"],validate=True),padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=b"UMN-MAILBOX-PASSWORD-v1")).decode()
 msg=EmailMessage();msg["Subject"]="Confirmă adresa ta pentru UMN NEXORA";msg["From"]=f"UMN NEXORA <{sender['email']}>";msg["To"]=email
 msg.set_content(f"Codul tău UMN NEXORA: {code}\nExpiră în 15 minute. Confirmă la https://signup.api.umn.internal/nexora/verify-email")
 msg.add_alternative(render_verification_email_html(email,code),subtype="html")
 with smtplib.SMTP_SSL("mail.umn.internal",465,timeout=20,context=ssl.create_default_context()) as smtp:smtp.login(sender["email"],password);smtp.send_message(msg)

def create_pending_signup(username,email,password):
 init_db();username,email=_validate_signup(username,email,password);now=int(time.time());salt=secrets.token_bytes(16);ph=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,PBKDF2_ROUNDS,dklen=32)
 code="".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24));cs=secrets.token_bytes(16)
 with connect() as db:
  if db.execute("SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,email)).fetchone():raise ValueError("Numele de utilizator sau e-mailul sunt deja folosite.")
  if db.execute("SELECT 1 FROM pending_signups WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,email)).fetchone():raise ValueError("Există deja o confirmare în așteptare. Cere retrimiterea codului.")
  db.execute("INSERT INTO pending_signups VALUES(?,?,?,?,?,?,?,?,?,?,?)",(username,email,salt,ph,cs,hashlib.sha256(cs+code.encode()).digest(),now+900,0,1,now,now))
 try:send_verification_email(email,code)
 except Exception as exc:
  with connect() as db:db.execute("UPDATE pending_signups SET last_sent_at=0 WHERE email=?",(email,))
  raise RuntimeError("E-mailul de confirmare nu a putut fi trimis.") from exc

def resend_pending_signup(email):
 now=int(time.time());email=email.strip().lower()
 with connect() as db:
  row=db.execute("SELECT * FROM pending_signups WHERE email=? COLLATE NOCASE",(email,)).fetchone()
  if not row:raise ValueError("Nu există o confirmare în așteptare.")
  if row["expires_at"]<=now:db.execute("DELETE FROM pending_signups WHERE email=?",(email,));raise ValueError("Codul a expirat. Începe din nou.")
  if row["send_count"]>=5:raise ValueError("Limita de retrimiteri a fost atinsă.")
  if row["last_sent_at"] and now-row["last_sent_at"]<60:raise ValueError("Așteaptă un minut înainte de retrimitere.")
  code="".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24));salt=secrets.token_bytes(16)
  db.execute("UPDATE pending_signups SET code_salt=?,code_hash=?,expires_at=?,attempts=0,send_count=send_count+1,last_sent_at=? WHERE email=?",(salt,hashlib.sha256(salt+code.encode()).digest(),now+900,now,email))
 try:send_verification_email(email,code)
 except Exception as exc:raise RuntimeError("Codul nu a putut fi retrimis.") from exc

def verify_pending_signup(email,code):
 email=email.strip().lower();code=code.strip()
 if not re.fullmatch(r"[A-Za-z0-9]{24}",code):raise ValueError("Codul trebuie să aibă exact 24 de caractere alfanumerice.")
 now=int(time.time())
 with connect() as db:
  row=db.execute("SELECT * FROM pending_signups WHERE email=? COLLATE NOCASE",(email,)).fetchone()
  if not row:raise ValueError("Nu există o confirmare în așteptare.")
  if row["expires_at"]<=now or row["attempts"]>=10:db.execute("DELETE FROM pending_signups WHERE email=?",(email,));raise ValueError("Cod expirat sau prea multe încercări.")
  digest=hashlib.sha256(bytes(row["code_salt"])+code.encode()).digest()
  if not hmac.compare_digest(bytes(row["code_hash"]),digest):db.execute("UPDATE pending_signups SET attempts=attempts+1 WHERE email=?",(email,));raise ValueError("Cod incorect.")
  username=row["username"];db.execute("INSERT INTO accounts(username,email,password_salt,password_hash,status,created_at,email_verified_at) VALUES(?,?,?,?,?,?,?)",(username,row["email"],row["password_salt"],row["password_hash"],"active",now,now));db.execute("DELETE FROM pending_signups WHERE email=?",(email,))
 return username

def purge_legacy_accounts():
 """Remove only unverified/Hub-orphan identities; preserve verified NEXORA users."""
 init_db();migration="20261218_purge_unverified_and_orphan_hub_users_v2"
 with connect() as db:
  if db.execute("SELECT 1 FROM schema_migrations WHERE name=?",(migration,)).fetchone():return 0
  verified={r[0].casefold() for r in db.execute("SELECT username FROM accounts WHERE email_verified_at>0").fetchall()}
  unverified=[r[0] for r in db.execute("SELECT username FROM accounts WHERE email_verified_at<=0").fetchall()]
 cleanup=set(unverified)
 hub_db=NEXORA_DB.parent/"jupyterhub.sqlite"
 if hub_db.is_file():
  from jupyterhub.orm import User,new_session_factory
  Session=new_session_factory(url="sqlite:///"+str(hub_db))
  with Session() as session:
   hub_names=[r[0] for r in session.query(User.name).all()]
   cleanup.update(name for name in hub_names if name.casefold()!="admin" and name.casefold() not in verified)
   if cleanup:
    for user in session.query(User).filter(User.name.in_(sorted(cleanup))).all():session.delete(user)
    session.commit()
 if cleanup:
  from server.umn_nexora_spawner import workspace_path
  for name in cleanup:
   base=workspace_path(name)
   for p in base.parent.glob(base.name+".*"):
    if p.is_file() or p.is_symlink():p.unlink(missing_ok=True)
    elif p.is_dir():shutil.rmtree(p)
 with connect() as db:
  for name in cleanup:
   db.execute("DELETE FROM accounts WHERE username=? COLLATE NOCASE",(name,))
   db.execute("DELETE FROM sanctions WHERE username=? COLLATE NOCASE",(name,))
   db.execute("DELETE FROM jobs WHERE username=? COLLATE NOCASE",(name,))
  db.execute("DELETE FROM pending_signups WHERE expires_at<=?",(int(time.time()),))
  db.execute("INSERT INTO schema_migrations(name,applied_at) VALUES(?,?)",(migration,int(time.time())))
 return len(cleanup)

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
  if not row or row["status"]!="active" or int(row["email_verified_at"] or 0)<=0 or not password_matches(row,password):return None
  blocked=sanction(row["username"])
  if blocked and blocked["status"] in {"suspended","banned"}:return None
  return row["username"]

class NexoraLandingHandler(BaseHandler):
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:40px}main{max-width:760px;margin:6vh auto;background:#132139;padding:34px;border-radius:20px}a{display:inline-block;margin:10px 10px 10px 0;padding:12px 18px;border-radius:10px;background:#65d5c4;color:#071321;text-decoration:none;font-weight:700}.secondary{background:#263b59;color:#e5edf8}</style>
  <main><h1>UMN NEXORA</h1><p>Cloud notebooks and isolated Python execution, powered by UMN runners.</p>
  <a href='/hub/login'>Sign in</a><a href='https://signup.api.umn.internal/nexora/sign-up'>Create NEXORA account</a>
  <p><a class='secondary' href='/hub/nexora/oneshot'>One-Shot execution</a><a class='secondary' href='/hub/nexora/account'>Account settings</a><a class='secondary' href='/hub/admin'>Admin</a></p></main>""")

class NexoraSignupBaseHandler(BaseHandler):
 # Signup has its own browser-scoped CSRF token. JupyterHub's normal anonymous
 # token also incorporates request identity, which can vary across mobile
 # network/proxy hops. The random HttpOnly SameSite cookie is the secret; the
 # hidden form token is an HMAC of that secret. XSRF checks remain mandatory.
 _signup_session_cookie="umn_nexora_signup_session"
 _signup_csrf_message=b"umn-nexora-signup-xsrf-v1"

 def _signup_session(self,create=False):
  session=self.get_cookie(self._signup_session_cookie)
  if session and re.fullmatch(r"[A-Za-z0-9_-]{40,}",session):
   return session
  if not create:return None
  session=secrets.token_urlsafe(48)
  self.set_cookie(self._signup_session_cookie,session,path="/",secure=True,
                  httponly=True,samesite="Lax",max_age=12*60*60)
  return session

 def _signup_csrf_token(self,session):
  return hmac.new(session.encode("ascii"),self._signup_csrf_message,
                  hashlib.sha256).hexdigest().encode("ascii")

 @property
 def xsrf_token(self):
  session=self._signup_session(create=True)
  return self._signup_csrf_token(session)

 def check_xsrf_cookie(self):
  if self.request.method in self._xsrf_safe_methods:return
  session=self._signup_session()
  supplied=(self.get_body_argument("_xsrf",None)
            or self.request.headers.get("X-Xsrftoken")
            or self.request.headers.get("X-Csrftoken"))
  if not session or not supplied:
   raise HTTPError(403,"NEXORA request verification is missing or expired. Reload the signup page.")
  expected=self._signup_csrf_token(session).decode("ascii")
  if not hmac.compare_digest(str(supplied),expected):
   raise HTTPError(403,"NEXORA request verification does not match this browser session. Reload the signup page.")

 def write_error(self,status_code,**kwargs):
  if status_code==403:
   self.set_header("Cache-Control","no-store")
   self.set_header("Content-Type","text/html; charset=utf-8")
   self.finish("<!doctype html><meta charset=utf-8><title>UMN NEXORA · Request blocked</title>"
    "<main style='font:16px system-ui;max-width:620px;margin:8vh auto;padding:30px;background:#132139;color:#e5edf8;border-radius:18px'>"
    "<h1>UMN NEXORA</h1><p>Verificarea cererii a expirat sau nu mai corespunde acestei sesiuni de browser.</p>"
    "<p>Reîncarcă formularul și încearcă din nou.</p>"
    "<a style='color:#65d5c4' href='https://signup.api.umn.internal/nexora/sign-up'>Înapoi la înregistrare</a></main>")
   return
  super().write_error(status_code,**kwargs)

 def canonical_host(self):
  if self.request.host.split(":",1)[0].lower()!=SIGNUP_HOST:self.redirect(SIGNUP_URL);return False
  return True
class NexoraSignupHandler(NexoraSignupBaseHandler):
 def _form(self,msg=""):
  e=f"<p>{html.escape(msg)}</p>" if msg else "";self.set_header("Cache-Control","no-store")
  self.finish("""<!doctype html><meta charset=utf-8><title>UMN NEXORA Signup</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:24px}main{max-width:620px;margin:5vh auto;background:#132139;padding:30px;border-radius:18px}input{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;background:#091426;color:white}button{padding:12px;background:#65d5c4;border:0;border-radius:8px}</style><main><h1>Create your NEXORA account</h1><p>Account activation requires the 24-character UMN email verification code.</p>"""+e+"""<form method='post' action='/nexora/sign-up'>"""+self.xsrf_form_html()+"""<input name='username' placeholder='Username' minlength='3' maxlength='32' required><input name='email' type='email' placeholder='Email' required><input name='password' type='password' placeholder='Password (12+ characters)' minlength='12' required><input name='password_confirm' type='password' placeholder='Confirm password' minlength='12' required><label><input style='width:auto' type='checkbox' name='terms' value='yes' required> I accept the NEXORA terms.</label><button>Send verification code</button></form></main>""")
 def get(self):
  if self.canonical_host():self._form()
 def post(self):
  if not self.canonical_host():return
  u=self.get_body_argument("username","");e=self.get_body_argument("email","").lower();p=self.get_body_argument("password","")
  if self.get_body_argument("terms","")!="yes" or p!=self.get_body_argument("password_confirm",""):self.set_status(400);return self._form("Check terms and password confirmation.")
  try:create_pending_signup(u,e,p)
  except ValueError as x:
   if "confirmare în așteptare" in str(x):
    self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}));return
   self.set_status(400);return self._form(str(x))
  except RuntimeError:
   self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e,"delivery":"retry"}));return
  self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}))
class NexoraVerifyEmailHandler(NexoraSignupBaseHandler):
 def _form(self,e,msg=""):
  e=html.escape(e,quote=True);m=f"<p>{html.escape(msg)}</p>" if msg else "";self.set_header("Cache-Control","no-store")
  self.finish("""<!doctype html><meta charset=utf-8><title>Verify NEXORA email</title><main style='font:16px system-ui;max-width:620px;margin:8vh auto;background:#132139;color:white;padding:30px;border-radius:18px'><h1>Confirm your email</h1><p>Enter the 24-character code. It expires in 15 minutes.</p>"""+m+"""<form method='post' action='/nexora/verify-email'>"""+self.xsrf_form_html()+"""<input type='email' name='email' value='"""+e+"""' required><input name='code' minlength='24' maxlength='24' pattern='[A-Za-z0-9]{24}' autocomplete='one-time-code' required><button>Verify and create account</button></form><form method='post' action='/nexora/resend-code'>"""+self.xsrf_form_html()+"""<input type='hidden' name='email' value='"""+e+"""'><button>Resend code</button></form></main>""")
 def get(self):
  if self.canonical_host():self._form(self.get_argument("email",""),"Delivery failed; use resend." if self.get_argument("delivery","") else "")
 def post(self):
  if not self.canonical_host():return
  e=self.get_body_argument("email","");c=self.get_body_argument("code","")
  try:verify_pending_signup(e,c)
  except ValueError as x:self.set_status(400);return self._form(e,str(x))
  self.redirect("https://nexora.umn.internal/hub/login")
class NexoraResendCodeHandler(NexoraSignupBaseHandler):
 def post(self):
  if not self.canonical_host():return
  e=self.get_body_argument("email","")
  try:resend_pending_signup(e)
  except (ValueError,RuntimeError) as x:self.set_status(400);return NexoraVerifyEmailHandler._form(self,e,str(x))
  self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}))
class NexoraLabRedirectHandler(BaseHandler):
 @authenticated
 def get(self):
  # Compatibility route: spawn the user's default server, then open JupyterLab.
  self.redirect("/hub/spawn?"+urlencode({"next":"/hub/user-redirect/lab"}))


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
 c.Spawner.default_url="/lab"
 c.Authenticator.allow_all=True
 c.Authenticator.admin_users={"admin"}
 # JupyterHub automatically prefixes every extra_handler with /hub/.
 # Keep patterns relative here; forms and API clients use the resulting /hub/nexora/* URLs.
 c.JupyterHub.extra_handlers=[(r"/nexora$",NexoraLandingHandler),(r"/nexora/sign-up",NexoraSignupHandler),(r"/nexora/verify-email",NexoraVerifyEmailHandler),(r"/nexora/resend-code",NexoraResendCodeHandler),(r"/lab/?$",NexoraLabRedirectHandler),
  (r"/nexora/account",NexoraAccountHandler),(r"/nexora/oneshot",NexoraOneShotHandler),
  (r"/nexora/api/oneshot",NexoraOneShotHandler),(r"/nexora/admin",NexoraAdminHandler)]
