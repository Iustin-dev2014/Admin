"""UMN VGPU Phase 1: isolated identity, portal, profiles and NEXORA enrollment."""
from __future__ import annotations
import hashlib, hmac, html, json, os, re, secrets, sqlite3, time, platform, pathlib, sys
from pathlib import Path
from email.message import EmailMessage
from tornado.web import RequestHandler

ROOT=Path(__file__).resolve().parents[1]
DB=Path(os.environ.get("UMN_VGPU_DB_PATH",ROOT/"database"/"vgpu"/"vgpu.sqlite3"))
COOKIE="umn_vgpu_session"; CSRF_COOKIE="umn_vgpu_csrf"
USER_RE=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
EMAIL_RE=re.compile(r"^[^\s@]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
ALPHABET="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
ROUNDS=310000; SESSION_TTL=1209600; CODE_TTL=900; ENROLL_TTL=3600
SIGNUP_HOST="signup.api.umn.internal"

def db_connect():
    DB.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    try: os.chmod(DB.parent,0o700)
    except OSError: pass
    d=sqlite3.connect(DB,timeout=20)
    try: os.chmod(DB,0o600)
    except OSError: pass
    d.row_factory=sqlite3.Row
    d.execute("PRAGMA journal_mode=WAL"); d.execute("PRAGMA foreign_keys=ON"); d.execute("PRAGMA busy_timeout=20000")
    return d

def init_db():
    with db_connect() as d:
        d.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,salt BLOB NOT NULL,pwhash BLOB NOT NULL,created INTEGER NOT NULL,verified INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pending(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,salt BLOB NOT NULL,pwhash BLOB NOT NULL,csalt BLOB NOT NULL,chash BLOB NOT NULL,expires INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,sent INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS sessions(tokenhash TEXT PRIMARY KEY,username TEXT NOT NULL COLLATE NOCASE,csrfhash TEXT NOT NULL,expires INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS instances(id TEXT PRIMARY KEY,username TEXT NOT NULL COLLATE NOCASE,label TEXT NOT NULL,config TEXT NOT NULL,state TEXT NOT NULL,created INTEGER NOT NULL,last_seen INTEGER NOT NULL DEFAULT 0,machine TEXT NOT NULL DEFAULT '{}');
        CREATE TABLE IF NOT EXISTS enrollments(tokenhash TEXT PRIMARY KEY,instance_id TEXT NOT NULL,username TEXT NOT NULL COLLATE NOCASE,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0,FOREIGN KEY(instance_id) REFERENCES instances(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS limits(bucket TEXT PRIMARY KEY,started INTEGER NOT NULL,count INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,username TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL,created INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS pairings(codehash TEXT PRIMARY KEY,instance_id TEXT NOT NULL,username TEXT NOT NULL COLLATE NOCASE,expires INTEGER NOT NULL,used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,instance_id TEXT NOT NULL,username TEXT NOT NULL COLLATE NOCASE,tokenhash TEXT NOT NULL UNIQUE,machine TEXT NOT NULL,created INTEGER NOT NULL,last_seen INTEGER NOT NULL,revoked INTEGER NOT NULL DEFAULT 0);
        CREATE INDEX IF NOT EXISTS idx_vgpu_devices_user ON devices(username,created);
        CREATE INDEX IF NOT EXISTS idx_vgpu_instances_user ON instances(username,created);
        """)

def rate(d,key,maximum,window):
    now=int(time.time()); r=d.execute("SELECT started,count FROM limits WHERE bucket=?",(key,)).fetchone()
    if not r or now-r["started"]>=window:
        d.execute("INSERT INTO limits VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET started=excluded.started,count=1",(key,now)); return
    if r["count"]>=maximum:
        d.commit()
        raise ValueError("Prea multe încercări. Așteaptă și încearcă din nou.")
    d.execute("UPDATE limits SET count=count+1 WHERE bucket=?",(key,))

def send_code(email,code):
    from server import umn_nexora_hub as mail
    credentials=mail._system_mail_credentials(); sender=credentials[0]
    m=EmailMessage(); m["Subject"]="Confirmă adresa pentru UMN VGPU"; m["From"]=f"UMN VGPU <{sender}>"; m["To"]=email
    m["Auto-Submitted"]="auto-generated"
    m.set_content(f"Codul tău UMN VGPU: {code}\nExpiră în 15 minute.\nhttps://{SIGNUP_HOST}/vgpu/verify-email")
    m.add_alternative(f"<html><body style='background:#071426;color:#eaf7ff;font:16px system-ui;padding:30px'><h1>UMN VGPU</h1><p>Confirmă adresa ta de e-mail:</p><h2 style='font-family:monospace;letter-spacing:3px'>{html.escape(code)}</h2><p>Codul expiră în 15 minute și poate fi folosit o singură dată.</p></body></html>",subtype="html")
    mail._send_system_message(m,credentials)

def create_pending(username,email,password):
    username=str(username or "").strip(); email=str(email or "").strip().lower()
    if not USER_RE.fullmatch(username) or username.casefold() in {"admin","root","support"}: raise ValueError("Numele trebuie să aibă 3–32 de caractere și să nu fie rezervat.")
    if not EMAIL_RE.fullmatch(email): raise ValueError("Adresa de e-mail nu este validă.")
    if not isinstance(password,str) or not 12<=len(password)<=256: raise ValueError("Parola trebuie să aibă 12–256 de caractere.")
    salt=secrets.token_bytes(16); pwhash=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,ROUNDS,dklen=32)
    code="".join(secrets.choice(ALPHABET) for _ in range(24)); csalt=secrets.token_bytes(16)
    chash=hashlib.sha256(csalt+code.encode()).digest(); now=int(time.time())
    with db_connect() as d:
        rate(d,"signup:"+email,3,3600)
        if d.execute("SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,email)).fetchone(): raise ValueError("Există deja un cont VGPU cu acest nume sau e-mail.")
        try:
            d.execute("DELETE FROM pending WHERE expires<?",(now,))
            d.execute("""INSERT INTO pending VALUES(?,?,?,?,?,?,?,0,?) ON CONFLICT(username) DO UPDATE SET email=excluded.email,salt=excluded.salt,pwhash=excluded.pwhash,csalt=excluded.csalt,chash=excluded.chash,expires=excluded.expires,attempts=0,sent=excluded.sent""",(username,email,salt,pwhash,csalt,chash,now+CODE_TTL,now))
        except sqlite3.IntegrityError as e: raise ValueError("Adresa de e-mail este deja asociată unei înregistrări VGPU în așteptare.") from e
    send_code(email,code)

def verify_signup(email,code):
    email=str(email or "").strip().lower(); code=str(code or "").strip(); now=int(time.time())
    with db_connect() as d:
        r=d.execute("SELECT * FROM pending WHERE email=? COLLATE NOCASE",(email,)).fetchone()
        if not r or r["expires"]<now or r["attempts"]>=5: raise ValueError("Cod invalid sau expirat. Solicită o nouă înregistrare.")
        expected=hashlib.sha256(bytes(r["csalt"])+code.encode()).digest()
        if not hmac.compare_digest(expected,bytes(r["chash"])):
            d.execute("UPDATE pending SET attempts=attempts+1 WHERE email=? COLLATE NOCASE",(email,)); d.commit()
            raise ValueError("Cod de verificare incorect.")
        d.execute("INSERT INTO accounts VALUES(?,?,?,?,?,?)",(r["username"],r["email"],r["salt"],r["pwhash"],now,now))
        d.execute("DELETE FROM pending WHERE email=? COLLATE NOCASE",(email,))
        d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(r["username"],"account_verified","email",now))

def create_session(username):
    token=secrets.token_urlsafe(48); csrf=secrets.token_urlsafe(32); now=int(time.time())
    with db_connect() as d:
        d.execute("DELETE FROM sessions WHERE expires<?",(now,))
        d.execute("INSERT INTO sessions VALUES(?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),username,hashlib.sha256(csrf.encode()).hexdigest(),now+SESSION_TTL))
    return token,csrf

def session_data(token):
    if not token or len(token)>256: return None
    with db_connect() as d: r=d.execute("SELECT username,csrfhash,expires FROM sessions WHERE tokenhash=?",(hashlib.sha256(token.encode()).hexdigest(),)).fetchone()
    return (r["username"],r["csrfhash"]) if r and r["expires"]>=int(time.time()) else None

def authenticate(identity,password):
    identity=str(identity or "").strip()
    with db_connect() as d:
        rate(d,"login:"+identity.casefold(),10,900)
        r=d.execute("SELECT username,salt,pwhash FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(identity,identity)).fetchone()
    if not r: return None
    candidate=hashlib.pbkdf2_hmac("sha256",str(password).encode(),bytes(r["salt"]),ROUNDS,dklen=32)
    return r["username"] if hmac.compare_digest(candidate,bytes(r["pwhash"])) else None

def clean_config(p):
    profile=str(p.get("profile","balanced"))
    if profile not in {"balanced","compute","ai","graphics","mixed"}: raise ValueError("Profil necunoscut.")
    purposes=p.get("purposes",["general"]); allowed={"ai","graphics","scientific","python","image","video","general"}
    if not isinstance(purposes,list) or not purposes or len(purposes)>7 or any(x not in allowed for x in purposes): raise ValueError("Scopuri invalide.")
    precision=str(p.get("precision","auto"))
    if precision not in {"auto","fp32","fp16","bf16","int8","int4"}: raise ValueError("Precizie invalidă.")
    priority=str(p.get("priority","normal"))
    if priority not in {"low","normal","high"}: raise ValueError("Prioritate invalidă.")
    threads=p.get("threads","auto")
    if threads!="auto":
        try: threads=max(1,min(64,int(threads)))
        except (ValueError,TypeError): raise ValueError("Număr de fire invalid.")
    return {"profile":profile,"purposes":purposes,"precision":precision,"priority":priority,"threads":threads,"external_gpu_providers":False,"runtime":"umn-vgpu-software-v1"}

def create_instance(username,payload):
    config=clean_config(payload); label=str(payload.get("label","My VGPU")).strip()[:48] or "My VGPU"
    iid="vgpu-"+secrets.token_hex(10); token=secrets.token_urlsafe(36); now=int(time.time())
    with db_connect() as d:
        d.execute("INSERT INTO instances(id,username,label,config,state,created) VALUES(?,?,?,?,?,?)",(iid,username,label,json.dumps(config,separators=(",",":")),"awaiting_notebook",now))
        d.execute("INSERT INTO enrollments(tokenhash,instance_id,username,expires) VALUES(?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),iid,username,now+ENROLL_TTL))
        d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(username,"instance_created",iid,now))
    return iid,token,config

def enroll(token,machine):
    if not isinstance(machine,dict): raise ValueError("Raportul notebook-ului este invalid.")
    safe={k:str(machine.get(k,""))[:160] for k in ("python","platform","architecture","cpu","logical_cpus","memory_bytes","simd","container")}
    for k,default,maximum in (("logical_cpus",1,512),("memory_bytes",0,2**63-1)):
        try: safe[k]=max(1 if k=="logical_cpus" else 0,min(maximum,int(safe[k])))
        except (ValueError,TypeError): safe[k]=default
    digest=hashlib.sha256(str(token or "").encode()).hexdigest(); now=int(time.time())
    with db_connect() as d:
        r=d.execute("SELECT * FROM enrollments WHERE tokenhash=?",(digest,)).fetchone()
        if not r or r["used"] or r["expires"]<now: raise ValueError("Cod invalid, expirat sau deja utilizat.")
        d.execute("UPDATE enrollments SET used=1 WHERE tokenhash=? AND used=0",(digest,))
        d.execute("UPDATE instances SET state='online',last_seen=?,machine=? WHERE id=?",(now,json.dumps(safe,separators=(",",":")),r["instance_id"]))
        row=d.execute("SELECT config FROM instances WHERE id=?",(r["instance_id"],)).fetchone()
        d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(r["username"],"notebook_enrolled",r["instance_id"],now))
    return {"instance_id":r["instance_id"],"state":"online","config":json.loads(row["config"]),"machine":safe}

def enrollment_script(token):
    ca_path=Path(os.environ.get("UMN_VGPU_ROOT_CA_FILE",ROOT/"runtime"/"umn-root-ca.crt"))
    if not ca_path.is_file():
        raise RuntimeError("UMN Root CA is unavailable; refusing to generate an enrollment script without verified TLS.")
    root_ca_pem=ca_path.read_text(encoding="ascii")
    return f'''# UMN VGPU Phase 1 — rulează într-o celulă Python NEXORA
import os,sys,json,platform,pathlib,urllib.request,ssl
TOKEN={token!r}
UMN_ROOT_CA_PEM={root_ca_pem!r}
ENDPOINT="https://{SIGNUP_HOST}/vgpu/api/enroll"
def memory_limit():
    for name in ("/sys/fs/cgroup/memory.max","/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            value=pathlib.Path(name).read_text().strip()
            if value!="max": return int(value)
        except Exception: pass
    try: return int(next(x.split()[1] for x in pathlib.Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemTotal:")))*1024
    except Exception: return 0
flags=""
try:
    for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
        if line.lower().startswith(("flags","features")): flags=" ".join(line.split(":",1)[1].split()); break
except Exception: pass
machine={{"python":sys.version.split()[0],"platform":platform.platform(),"architecture":platform.machine(),"cpu":platform.processor() or platform.machine(),"logical_cpus":os.cpu_count() or 1,"memory_bytes":memory_limit(),"simd":" ".join(x for x in ("avx2","avx512f","fma","neon","sse4_2") if x in flags.split()),"container":"nexora-notebook"}}
request=urllib.request.Request(ENDPOINT,data=json.dumps({{"token":TOKEN,"machine":machine}}).encode(),headers={{"Content-Type":"application/json"}},method="POST")
context=ssl.create_default_context(cadata=UMN_ROOT_CA_PEM)
try:
    with urllib.request.urlopen(request,context=context,timeout=20) as response: result=json.loads(response.read().decode())
except Exception as exc: raise RuntimeError("VGPU enrollment failed. Confirm UMN Root CA trust in NEXORA. "+str(exc)) from exc
if not result.get("ok"): raise RuntimeError("UMN VGPU rejected enrollment: "+str(result.get("error","unknown")))
root=pathlib.Path.home()/".umn-vgpu"; root.mkdir(mode=0o700,parents=True,exist_ok=True); os.chmod(root,0o700)
target=root/"instance.json"; temp=target.with_suffix(".tmp")
temp.write_text(json.dumps({{"schema_version":1,"instance_id":result["instance_id"],"state":"enrolled","runtime":result["config"],"machine":result["machine"]}},indent=2)+"\\n")
os.chmod(temp,0o600); temp.replace(target); TOKEN=None
print("UMN VGPU enrollment successful:",result["instance_id"])
runtime=result["config"]
threads=runtime["threads"] if runtime["threads"]!="auto" else max(1,int(result["machine"]["logical_cpus"]))
threads=min(threads,max(1,int(result["machine"]["logical_cpus"])))
mem=int(result["machine"]["memory_bytes"]); mem_budget=int(mem*0.80) if mem else 0
os.environ["OMP_NUM_THREADS"]=str(threads); os.environ["MKL_NUM_THREADS"]=str(threads)
os.environ["OPENBLAS_NUM_THREADS"]=str(threads); os.environ["NUMEXPR_NUM_THREADS"]=str(threads)
os.environ["UMN_VGPU_PROFILE"]=runtime["profile"]; os.environ["UMN_VGPU_MEMORY_BUDGET_BYTES"]=str(mem_budget)
os.environ["UMN_VGPU_PRECISION_POLICY"]=runtime["precision"]; os.environ["UMN_VGPU_PRIORITY"]=runtime["priority"]\nos.environ["UMN_VGPU_PURPOSES"]=json.dumps(runtime["purposes"])
try:
    import threadpoolctl
    _umn_vgpu_thread_limit=threadpoolctl.threadpool_limits(limits=threads)
except Exception: pass
try:
    import torch
    torch.set_num_threads(threads)
except Exception: pass
effective_priority=runtime["priority"]
if effective_priority=="low":
    try: os.nice(5)
    except (AttributeError,OSError): pass
elif effective_priority=="high":
    try: os.nice(-1)
    except (AttributeError,OSError): effective_priority="normal (unprivileged fallback)"
os.environ["UMN_VGPU_EFFECTIVE_PRIORITY"]=effective_priority
print("CPU threads configured:",threads,"| memory budget GiB:",round(mem_budget/1024**3,2),"| priority:",effective_priority)
print("Configuration saved:",target)
print("Phase 1 registers and configures the software runtime; AI/graphics kernel engines follow in later phases.")
'''

def page(title,body):
    return """<!doctype html><html lang=ro><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=theme-color content='#071426'><meta name=robots content='noindex,nofollow'><title>"""+html.escape(title)+""" · UMN VGPU</title><style>
:root{color-scheme:dark;--bg:#071426;--panel:#0d2035;--line:#1d4058;--mint:#55dccc;--muted:#9bb2c6}*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(ellipse at 18% 0%,#123b50 0,transparent 36%),radial-gradient(ellipse at 90% 30%,#142b50 0,transparent 35%),var(--bg);color:#eaf7ff;font:16px/1.65 system-ui,sans-serif}.wrap{width:min(1120px,calc(100% - 36px));margin:auto}.nav{display:flex;justify-content:space-between;padding:24px 0}.brand{font-weight:900;letter-spacing:3px;color:var(--mint)}.hero{padding:55px 0 35px}.eyebrow{color:var(--mint);letter-spacing:3px;font-size:12px;font-weight:800}.hero h1{font-size:clamp(38px,7vw,72px);line-height:1.04;max-width:850px;margin:12px 0}.gradient{background:linear-gradient(90deg,#fff,var(--mint),#a9baff);background-clip:text;color:transparent}.lead{max-width:780px;color:#b8cde0;font-size:18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin:28px 0}.panel{padding:23px;border:1px solid var(--line);border-radius:20px;background:linear-gradient(145deg,#10263d,#091a2c);box-shadow:0 18px 50px #0003}.muted{color:var(--muted)}label{display:block;margin:14px 0 6px;color:#c9dce9;font-weight:650}input,select,textarea{width:100%;padding:13px 14px;border:1px solid #31516a;border-radius:11px;background:#071426;color:#effaff;font:inherit}input:focus,select:focus{outline:2px solid #55dccc66;border-color:var(--mint)}button,.button{display:inline-block;border:0;border-radius:12px;padding:13px 20px;background:var(--mint);color:#06212b;font-weight:850;font:inherit;cursor:pointer;text-decoration:none}.secondary{background:#17334b;color:#e8f7ff;border:1px solid #31516a}.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}.check{display:flex;gap:9px;align-items:center}.check input{width:auto}.notice{padding:14px;border-radius:12px;background:#102f40;border:1px solid #2b6671;color:#c8fff6}.error{background:#3a1c2a;border-color:#82445a;color:#ffd9e2}.footer{padding:55px 0;color:var(--muted);font-size:13px}.orb{width:10px;height:10px;border-radius:50%;background:var(--mint);display:inline-block;box-shadow:0 0 20px var(--mint);animation:pulse 2s infinite}@keyframes pulse{50%{opacity:.35;box-shadow:0 0 4px var(--mint)}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}
</style></head><body><div class=wrap><nav class=nav><a class=brand href='https://vgpu.umn.internal'>UMN / VGPU</a><span class=muted><i class=orb></i> SOFTWARE COMPUTE FABRIC</span></nav>"""+body+"""<footer class=footer>UMN VGPU · Software virtual compute · Private UMN infrastructure · Phase 1</footer></div></body></html>"""

class Base(RequestHandler):
    def initialize(self):
        self.set_header("Cache-Control","no-store, max-age=0"); self.set_header("X-Content-Type-Options","nosniff")
        self.set_header("Referrer-Policy","same-origin")
        self.set_header("Content-Security-Policy","default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    def show(self,title,body): self.finish(page(title,body))
    def user(self):
        s=session_data(self.get_cookie(COOKIE,"")); return s[0] if s else None
    def csrf_field(self): return "<input type=hidden name=_csrf value='"+html.escape(self.get_cookie(CSRF_COOKIE,""),quote=True)+"'>"
    def csrf_ok(self):
        s=session_data(self.get_cookie(COOKIE,"")); v=self.get_body_argument("_csrf",""); c=self.get_cookie(CSRF_COOKIE,"")
        return bool(s and v and c and hmac.compare_digest(v,c) and hmac.compare_digest(hashlib.sha256(v.encode()).hexdigest(),s[1]))
    def login_cookie(self,user):
        token,csrf=create_session(user)
        self.set_cookie(COOKIE,token,path="/",secure=True,httponly=True,samesite="Lax",max_age=SESSION_TTL)
        self.set_cookie(CSRF_COOKIE,csrf,path="/",secure=True,httponly=True,samesite="Strict",max_age=SESSION_TTL)

class Portal(Base):
    def get(self):
        user=self.user()
        if user:
            with db_connect() as d: rows=d.execute("SELECT id,label,state,config FROM instances WHERE username=? COLLATE NOCASE ORDER BY created DESC",(user,)).fetchall()
            cards="".join("<article class=panel><h3>"+html.escape(r["label"])+"</h3><p class=muted>"+html.escape(r["id"])+" · "+html.escape(r["state"])+"</p><p>"+html.escape(json.loads(r["config"])["profile"].upper())+"</p></article>" for r in rows) or "<p class=muted>Nu ai creat încă nicio instanță.</p>"
            self.show("Dashboard",f"<section class=hero><p class=eyebrow>PRIVATE COMPUTE CONTROL PLANE</p><h1>Bun venit, <span class=gradient>{html.escape(user)}</span>.</h1><p class=lead>Configurează resurse software și asociază-le unui notebook NEXORA.</p><div class=row><a class=button href='/vgpu/create'>＋ Create new vCPU</a><a class='button secondary' href='/vgpu/pair'>Pair Device</a><a class='button secondary' href='/vgpu/logout'>Deconectare</a></div></section><h2>Instanțele tale</h2><div class=grid>{cards}</div>"); return
        self.show("Software Virtual Compute","""<section class=hero><p class=eyebrow>UMN · SOFTWARE COMPUTE FABRIC</p><h1><span class=gradient>Mai mult decât CPU.</span><br>Un runtime. Mai multe motoare.</h1><p class=lead>UMN VGPU construiește un strat software unificat pentru calcule numerice, AI și procesare grafică, folosind resursele CPU și memoria disponibile în notebook-ul NEXORA.</p><div class=grid><article class=panel><h3>01 · AI Compute</h3><p class=muted>Operații tensoriale, GEMM, cuantizare și primitive de inferență — etapizat, cu măsurători reale.</p></article><article class=panel><h3>02 · Graphics</h3><p class=muted>Pipeline software pentru procesare de imagini, rasterizare și randare CPU.</p></article><article class=panel><h3>03 · Kernel Runtime</h3><p class=muted>Fire de execuție, SIMD disponibil, planificare și alocare controlată a memoriei.</p></article></div><div class=notice>VGPU este accelerator software. Nu creează siliciu GPU, nu apare în nvidia-smi și performanța este limitată de CPU/RAM real.</div></section><section class=grid><article class=panel><h2>Arhitectură modulară</h2><p>API Python → Runtime virtual → Scheduler → Kernel Engine → CPU/SIMD. Motoarele AI și Graphics vor folosi aceeași infrastructură de memorie și cozi.</p></article><article class=panel><h2>Izolare și confidențialitate</h2><p>Conturile, sesiunile, configurațiile și tokenurile VGPU sunt separate de identitatea NEXORA. Asocierea folosește un cod unic, temporar și de unică folosință.</p></article><article class=panel><h2>Compatibilitate realistă</h2><p>Faza 1 pregătește configurația și enrollment-ul. Adaptoarele PyTorch/ONNX/llama.cpp și API-urile grafice vor fi livrate progresiv, după validarea motoarelor.</p></article></section><section class=panel><h2>Începe cu un cont VGPU separat</h2><p class=muted>Confirmarea e-mailului este obligatorie.</p><div class=row><a class=button href=/vgpu/sign-up>Creează cont</a><a class='button secondary' href=/vgpu/login>Autentificare</a></div></section>""")

class Signup(Base):
    def get(self):
        self.show("Creează cont","""<section class=hero><p class=eyebrow>NEW IDENTITY · VGPU ONLY</p><h1>Creează contul <span class=gradient>VGPU</span></h1><p class=lead>Identitate separată și verificare obligatorie prin e-mail.</p></section><form class=panel method=post action=/vgpu/sign-up><label>Username</label><input name=username minlength=3 maxlength=32 autocomplete=username required><label>E-mail</label><input name=email type=email maxlength=254 autocomplete=email required><label>Parolă (minimum 12 caractere)</label><input name=password type=password minlength=12 maxlength=256 autocomplete=new-password required><label class=check><input type=checkbox name=terms value=yes required> Accept termenii UMN VGPU.</label><p><button>Trimite codul de verificare</button></p></form>""")
    def post(self):
        try:
            if self.get_body_argument("terms","")!="yes": raise ValueError("Trebuie să accepți termenii UMN VGPU.")
            create_pending(self.get_body_argument("username",""),self.get_body_argument("email",""),self.get_body_argument("password",""))
            self.redirect("/vgpu/verify-email?email="+self.get_body_argument("email",""))
        except ValueError as e:
            self.set_status(400); self.show("Înregistrare","<div class='panel notice error'>"+html.escape(str(e))+"</div><p><a href=/vgpu/sign-up>Încearcă din nou</a></p>")
        except Exception:
            self.set_status(503); self.show("E-mail indisponibil","<div class='panel notice error'>Nu am putut trimite codul. Contul nu a fost activat; încearcă mai târziu.</div>")

class Verify(Base):
    def get(self):
        email=html.escape(self.get_query_argument("email",""),quote=True)
        self.show("Confirmă e-mailul",f"<section class=hero><p class=eyebrow>EMAIL VERIFICATION</p><h1>Un ultim pas.</h1><p class=lead>Introdu codul de 24 de caractere primit prin e-mail.</p></section><form class=panel method=post action=/vgpu/verify-email><label>E-mail</label><input name=email type=email value='{email}' required><label>Cod</label><input name=code minlength=24 maxlength=24 pattern='[A-Za-z0-9]{{24}}' autocomplete=one-time-code required><button>Verifică și activează contul</button></form>")
    def post(self):
        try: verify_signup(self.get_body_argument("email",""),self.get_body_argument("code","")); self.redirect("/vgpu/login?verified=1")
        except ValueError as e:
            self.set_status(400); self.show("Verificare","<div class='panel notice error'>"+html.escape(str(e))+"</div><p><a href=/vgpu/verify-email>Reîncearcă</a></p>")

class Login(Base):
    def get(self):
        notice="<div class=notice>Adresa a fost confirmată. Te poți autentifica.</div>" if self.get_query_argument("verified","") else ""
        self.show("Autentificare",f"<section class=hero><p class=eyebrow>SECURE ACCESS</p><h1>Intră în <span class=gradient>VGPU</span>.</h1></section><form class=panel method=post action=/vgpu/login>{notice}<label>Username sau e-mail</label><input name=username autocomplete=username required><label>Parolă</label><input name=password type=password autocomplete=current-password required><button>Autentificare</button></form><p><a href=/vgpu/sign-up>Creează cont VGPU</a></p>")
    def post(self):
        try: user=authenticate(self.get_body_argument("username",""),self.get_body_argument("password",""))
        except ValueError as e:
            self.set_status(429); self.show("Autentificare","<div class='panel notice error'>"+html.escape(str(e))+"</div>"); return
        if not user:
            self.set_status(401); self.show("Autentificare","<div class='panel notice error'>Date de autentificare incorecte.</div><p><a href=/vgpu/login>Reîncearcă</a></p>"); return
        self.login_cookie(user); self.redirect("/vgpu")

class Logout(Base):
    def get(self):
        token=self.get_cookie(COOKIE,"")
        if token:
            with db_connect() as d: d.execute("DELETE FROM sessions WHERE tokenhash=?",(hashlib.sha256(token.encode()).hexdigest(),))
        self.clear_cookie(COOKIE,path="/"); self.clear_cookie(CSRF_COOKIE,path="/"); self.redirect("/vgpu")

class Create(Base):
    def get(self):
        if not self.user(): self.redirect("/vgpu/login"); return
        self.show("Configurează vCPU",f"""<section class=hero><p class=eyebrow>INSTANCE BUILDER</p><h1>Configurează <span class=gradient>noul vCPU</span>.</h1><p class=lead>Alege profilul. Selecțiile devin setări concrete ale runtime-ului, validate apoi în notebook.</p></section><form class=panel method=post action=/vgpu/create>{self.csrf_field()}<label>Numele instanței</label><input name=label maxlength=48 value='My VGPU'><label>Profil</label><select name=profile><option value=balanced>Balanced</option><option value=compute>Compute</option><option value=ai>AI</option><option value=graphics>Graphics</option><option value=mixed>Mixed</option></select><label>Scopuri (multiple)</label><div class=grid><label class=check><input type=checkbox name=purposes value=ai> AI / ML</label><label class=check><input type=checkbox name=purposes value=graphics> Grafică 2D/3D</label><label class=check><input type=checkbox name=purposes value=scientific> Științific</label><label class=check><input type=checkbox name=purposes value=python checked> Python</label><label class=check><input type=checkbox name=purposes value=image> Imagini</label><label class=check><input type=checkbox name=purposes value=video> Video</label></div><label>Precizie numerică</label><select name=precision><option value=auto>Auto</option><option value=fp32>FP32</option><option value=fp16>FP16 (dacă există kernel compatibil)</option><option value=bf16>BF16 (dacă există kernel compatibil)</option><option value=int8>INT8</option><option value=int4>INT4</option></select><label>Prioritate</label><select name=priority><option value=low>Low</option><option value=normal selected>Normal</option><option value=high>High</option></select><label>Fire CPU</label><select name=threads><option value=auto>Auto</option><option>1</option><option>2</option><option>4</option><option>8</option><option>16</option><option>32</option></select><p class=notice>Fără GPU extern. CPU și memoria vor fi validate în containerul NEXORA.</p><button>Create new vCPU</button></form>""")
    def post(self):
        user=self.user()
        if not user: self.redirect("/vgpu/login"); return
        if not self.csrf_ok(): self.set_status(403); self.show("Sesiune expirată","<div class=notice>Reîncarcă formularul.</div>"); return
        payload={"label":self.get_body_argument("label","My VGPU"),"profile":self.get_body_argument("profile","balanced"),"purposes":self.get_body_arguments("purposes",[]) or ["general"],"precision":self.get_body_argument("precision","auto"),"priority":self.get_body_argument("priority","normal"),"threads":self.get_body_argument("threads","auto")}
        try: iid,token,config=create_instance(user,payload)
        except ValueError as e: self.set_status(400); self.show("Configurație invalidă","<div class='notice error'>"+html.escape(str(e))+"</div>"); return
        script=enrollment_script(token)
        body=f"""<section class=hero><p class=eyebrow>INSTANCE CREATED · {html.escape(iid)}</p><h1>Conectează <span class=gradient>NEXORA</span>.</h1><p class=lead>Rulează scriptul într-o celulă Python. Codul este temporar și de unică folosință.</p></section><section class=panel><p class=notice>Profil: {config["profile"]} · Precizie: {config["precision"]} · Prioritate: {config["priority"]}</p><textarea id=script readonly style='width:100%;min-height:320px;font:13px/1.5 monospace'>{html.escape(script)}</textarea><p class=row><button type=button id=copy>Copiază scriptul Python</button><a class='button secondary' href=/vgpu>Dashboard</a></p><script>document.getElementById('copy').addEventListener('click',()=>navigator.clipboard.writeText(document.getElementById('script').value).then(()=>document.getElementById('copy').textContent='Copiat!'))</script><p class=muted>Tokenul expiră în 60 de minute. Nu îl publica.</p></section>"""
        self.show("Asociază notebook-ul",body)

class EnrollAPI(Base):
    def post(self):
        try:
            if self.request.headers.get("Content-Type","").split(";")[0].lower()!="application/json": raise ValueError("Content-Type must be application/json.")
            p=json.loads(self.request.body or b"{}"); result=enroll(p.get("token",""),p.get("machine",{}))
            self.set_header("Content-Type","application/json"); self.finish(json.dumps({"ok":True,**result}))
        except (ValueError,json.JSONDecodeError) as e:
            self.set_status(400); self.finish(json.dumps({"ok":False,"error":str(e)}))
        except Exception:
            self.set_status(500); self.finish(json.dumps({"ok":False,"error":"enrollment_internal_error"}))


class PairDevice(Base):
    def get(self):
        user=self.user()
        if not user:self.redirect("/vgpu/login");return
        with db_connect() as d: rows=d.execute("SELECT id,label FROM instances WHERE username=? COLLATE NOCASE ORDER BY created DESC",(user,)).fetchall()
        if not rows:self.show("Pair Device","<section class=hero><h1>Creează mai întâi o instanță.</h1><a class=button href=/vgpu/create>Create VGPU</a></section>");return
        options="".join("<option value='"+html.escape(r["id"],quote=True)+"'>"+html.escape(r["label"])+" · "+html.escape(r["id"])+"</option>" for r in rows)
        self.show("Pair Device","<section class=hero><p class=eyebrow>SECURE DEVICE ENROLLMENT</p><h1>Asociază un <span class=gradient>dispozitiv</span>.</h1><p class=lead>Codul este temporar, de unică folosință și legat de instanța selectată.</p></section><form class=panel method=post action=/vgpu/pair>"+self.csrf_field()+"<label>Instanță VGPU</label><select name=instance_id required>"+options+"</select><button>Generează cod Pair</button></form>")
    def post(self):
        user=self.user()
        if not user:self.set_status(401);self.finish("authentication_required");return
        if not self.csrf_ok():self.set_status(403);self.finish("csrf_failed");return
        iid=self.get_body_argument("instance_id","")
        code="".join(secrets.choice(ALPHABET) for _ in range(32));now=int(time.time())
        with db_connect() as d:
            row=d.execute("SELECT id FROM instances WHERE id=? AND username=? COLLATE NOCASE",(iid,user)).fetchone()
            if not row:self.set_status(404);self.finish("instance_not_found");return
            d.execute("DELETE FROM pairings WHERE expires<? OR used=1",(now,))
            d.execute("INSERT INTO pairings(codehash,instance_id,username,expires) VALUES(?,?,?,?)",(hashlib.sha256(code.encode()).hexdigest(),iid,user,now+600))
            d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(user,"pair_code_created",iid,now))
        package_host=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()
        if not package_host:
            self.set_status(503);self.show("Package index indisponibil","<div class=notice error>Serverul privat UMN PyPI nu este configurat pentru această sesiune.</div>");return
        ca_path=Path(os.environ.get("UMN_VGPU_ROOT_CA_FILE",ROOT/"runtime"/"umn-root-ca.crt"))
        if not ca_path.is_file():
            self.set_status(503);self.show("Root CA indisponibil","<div class=notice error>UMN Root CA nu este disponibil; asocierea TLS nu poate fi generată în siguranță.</div>");return
        import base64
        ca_b64=base64.b64encode(ca_path.read_bytes()).decode("ascii")
        command="python -m pip install --index-url http://"+package_host+":8083/simple --trusted-host "+package_host+" vGPU-driver[ai] --extra-index-url https://pypi.org/simple && UMN_VGPU_CA_PEM_B64="+ca_b64+" vgpu pair --code "+code+" --server https://"+SIGNUP_HOST
        body="<section class=hero><p class=eyebrow>PAIR CODE CREATED · EXPIRES IN 10 MINUTES</p><h1>Dispozitivul este gata de <span class=gradient>asociere</span>.</h1><p class=lead>Instalează driverul, apoi rulează comanda de mai jos. Codul poate fi folosit o singură dată.</p></section><section class=panel><label>Comandă de instalare și asociere</label><textarea id=paircmd readonly style='width:100%;min-height:100px;font:14px monospace'>"+html.escape(command)+"</textarea><button type=button id=copy>Copiează comanda</button><p class=muted>Nu distribui codul. După asociere, credentialul dispozitivului este stocat local cu permisiuni restrictive.</p></section><script>document.getElementById('copy').onclick=()=>navigator.clipboard.writeText(document.getElementById('paircmd').value).then(()=>document.getElementById('copy').textContent='Copiat!')</script>"
        self.show("Pair Device",body)

class PairAPI(Base):
    def post(self):
        try:
            if self.request.headers.get("Content-Type","").split(";")[0].lower()!="application/json":raise ValueError("content_type_required")
            p=json.loads(self.request.body or b"{}");code=str(p.get("code",""));secret=str(p.get("device_secret",""));machine=p.get("machine",{})
            if not re.fullmatch(r"[A-Za-z0-9]{32}",code) or len(secret)<40 or len(secret)>256 or not isinstance(machine,dict):raise ValueError("invalid_pair_request")
            digest=hashlib.sha256(code.encode()).hexdigest();now=int(time.time())
            safe={k:str(machine.get(k,""))[:160] for k in ("python","platform","architecture","cpu","logical_cpus","simd","container")}
            try:safe["logical_cpus"]=max(1,min(512,int(safe["logical_cpus"])))
            except (ValueError,TypeError):safe["logical_cpus"]=1
            with db_connect() as d:
                row=d.execute("SELECT * FROM pairings WHERE codehash=? AND used=0 AND expires>=?",(digest,now)).fetchone()
                if not row:raise ValueError("pair_code_invalid_expired_or_used")
                device="vgpu-dev-"+secrets.token_hex(10)
                changed=d.execute("UPDATE pairings SET used=1 WHERE codehash=? AND used=0",(digest,))
                if changed.rowcount!=1:raise ValueError("pair_code_already_used")
                d.execute("INSERT INTO devices VALUES(?,?,?,?,?,?,?,0)",(device,row["instance_id"],row["username"],hashlib.sha256(secret.encode()).hexdigest(),json.dumps(safe,separators=(",",":")),now,now))
                d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(row["username"],"device_paired",device,now))
            self.set_header("Content-Type","application/json")
            self.finish(json.dumps({"ok":True,"device_id":device,"paired_at":now,"runtime":"umn-vgpu-software-v2","execution_device":"cpu","external_gpu_providers":False}))
        except (ValueError,json.JSONDecodeError) as e:
            self.set_status(400);self.set_header("Content-Type","application/json");self.finish(json.dumps({"ok":False,"error":str(e)}))
        except Exception:
            self.set_status(500);self.set_header("Content-Type","application/json");self.finish(json.dumps({"ok":False,"error":"pair_internal_error"}))

class DeviceHeartbeat(Base):
    def post(self):
        try:
            p=json.loads(self.request.body or b"{}");device=str(p.get("device_id",""));secret=str(p.get("device_secret",""))
            if not re.fullmatch(r"vgpu-dev-[a-f0-9]{20}",device) or len(secret)<40:raise ValueError("invalid_device_credentials")
            with db_connect() as d:
                row=d.execute("SELECT * FROM devices WHERE id=? AND revoked=0",(device,)).fetchone()
                if not row or not hmac.compare_digest(row["tokenhash"],hashlib.sha256(secret.encode()).hexdigest()):raise ValueError("device_not_authorized")
                now=int(time.time());d.execute("UPDATE devices SET last_seen=?,machine=? WHERE id=?",(now,json.dumps(p.get("machine",{}),separators=(",",":")),device))
                instance=d.execute("SELECT config FROM instances WHERE id=?",(row["instance_id"],)).fetchone()
            from server import umn_vgpu_runtime as runtime
            self.set_header("Content-Type","application/json")
            self.finish(json.dumps({"ok":True,"device_id":device,"state":"paired","last_seen":now,
              "runtime":json.loads(instance["config"]) if instance else {},"runtime_status":runtime.capabilities()}))
        except (ValueError,json.JSONDecodeError) as e:
            self.set_status(403);self.set_header("Content-Type","application/json");self.finish(json.dumps({"ok":False,"error":str(e)}))
        except Exception:
            self.set_status(500);self.set_header("Content-Type","application/json");self.finish(json.dumps({"ok":False,"error":"heartbeat_internal_error"}))

def routes():
    init_db()
    return [(r"/",Portal),(r"/vgpu/?",Portal),(r"/vgpu/sign-up",Signup),(r"/vgpu/verify-email",Verify),(r"/vgpu/login",Login),(r"/vgpu/logout",Logout),(r"/vgpu/create",Create),(r"/vgpu/pair",PairDevice),(r"/vgpu/api/enroll",EnrollAPI),(r"/vgpu/api/pair",PairAPI),(r"/vgpu/api/heartbeat",DeviceHeartbeat)]
