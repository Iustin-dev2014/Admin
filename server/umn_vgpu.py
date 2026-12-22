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
    accelerator_model=str(p.get("accelerator_model",p.get("model","mtx2080"))).strip().lower()\n    if accelerator_model not in {"mtx2080","mtx3060"}: raise ValueError("Modelul acceleratorului trebuie să fie MTX 2080 sau MTX 3060.")\n    if accelerator_model=="mtx2080" and any(x in purposes for x in ("image","video")): raise ValueError("Generarea AI de imagini și videoclipuri necesită vGPU MTX 3060.")\n    precision=str(p.get("precision","auto"))
    if precision not in {"auto","fp32","fp16","bf16","int8","int4"}: raise ValueError("Precizie invalidă.")
    priority=str(p.get("priority","normal"))
    if priority not in {"low","normal","high"}: raise ValueError("Prioritate invalidă.")
    threads=p.get("threads","auto")
    if threads!="auto":
        try: threads=max(1,min(64,int(threads)))
        except (ValueError,TypeError): raise ValueError("Număr de fire invalid.")
    return {"profile":profile,"accelerator_model":accelerator_model,"purposes":purposes,"precision":precision,"priority":priority,"threads":threads,"external_gpu_providers":False,"runtime":"umn-vgpu-hybrid-v3","driver_required":True,"driver_protocol":"umn-vgpu/1","physical_gpu":False}

def create_instance(username,payload):
    config=clean_config(payload); label=str(payload.get("label","My VGPU")).strip()[:48] or "My VGPU"
    iid="vgpu-"+secrets.token_hex(10); token=secrets.token_urlsafe(36); now=int(time.time())
    with db_connect() as d:
        d.execute("INSERT INTO instances(id,username,label,config,state,created) VALUES(?,?,?,?,?,?)",(iid,username,label,json.dumps(config,separators=(",",":")),"awaiting_notebook",now))
        d.execute("INSERT INTO enrollments(tokenhash,instance_id,username,expires) VALUES(?,?,?,?)",(hashlib.sha256(token.encode()).hexdigest(),iid,username,now+ENROLL_TTL))
        d.execute("INSERT INTO audit(username,action,detail,created) VALUES(?,?,?,?)",(username,"instance_created",iid,now))
    return iid,token,config

def verify_driver_protocol(token, driver):
    """Fail closed unless the official driver proves the required wire protocol."""
    if not isinstance(driver,dict): raise ValueError("VGPU_DRIVER_MISSING: instalează vgpu-driver==3.0.0 în mediul NEXORA.")
    if driver.get("protocol")!="umn-vgpu/1" or driver.get("protocol_version")!=1:
        raise ValueError("VGPU_DRIVER_PROTOCOL_MISMATCH: versiunea protocolului driverului nu este compatibilă.")
    version=str(driver.get("driver_version",""))
    if version!="3.0.0": raise ValueError("VGPU_DRIVER_VERSION_MISMATCH: este necesar vgpu-driver 3.0.0.")
    nonce=str(driver.get("nonce",""))
    if not re.fullmatch(r"[A-Za-z0-9_-]{20,80}",nonce): raise ValueError("VGPU_DRIVER_HANDSHAKE_INVALID: nonce invalid.")
    expected=hmac.new(str(token).encode("utf-8"),f"UMN-VGPU-HANDSHAKE|1|{version}|{nonce}".encode("utf-8"),hashlib.sha256).hexdigest()
    proof=str(driver.get("proof",""))
    if not re.fullmatch(r"[0-9a-f]{64}",proof) or not hmac.compare_digest(expected,proof):
        raise ValueError("VGPU_DRIVER_HANDSHAKE_FAILED: driverul nu a demonstrat protocolul UMN VGPU.")
    return {"protocol":"umn-vgpu/1","driver_version":version,"verified":True}

def enroll(token,machine,driver=None):
    verify_driver_protocol(token,driver)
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
    return {"instance_id":r["instance_id"],"state":"online","config":json.loads(row["config"]),"machine":safe,"driver_protocol":"umn-vgpu/1"}

def enrollment_script(token):
    ca_path=Path(os.environ.get("UMN_VGPU_ROOT_CA_FILE",ROOT/"runtime"/"umn-root-ca.crt"))
    if not ca_path.is_file():
        raise RuntimeError("UMN Root CA is unavailable; refusing to generate an enrollment script without verified TLS.")
    root_ca_pem=ca_path.read_text(encoding="ascii")
    return f'''# UMN VGPU enrollment — rulează în NEXORA chiar și când acceleratorul curent este CPU.
# Acest script doar înregistrează instanța; nu instalează și nu activează driverul.
import os,sys,json,platform,pathlib,urllib.request,urllib.error,ssl,hashlib,hmac,secrets
TOKEN={token!r}
UMN_ROOT_CA_PEM={root_ca_pem!r}
DRIVER_VERSION="3.0.0"
nonce=secrets.token_urlsafe(24)
proof=hmac.new(TOKEN.encode("utf-8"),("UMN-VGPU-HANDSHAKE|1|"+DRIVER_VERSION+"|"+nonce).encode("utf-8"),hashlib.sha256).hexdigest()
driver={{"protocol":"umn-vgpu/1","protocol_version":1,"driver_version":DRIVER_VERSION,"nonce":nonce,"proof":proof}}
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
request=urllib.request.Request(ENDPOINT,data=json.dumps({{"token":TOKEN,"machine":machine,"driver":driver}}).encode(),headers={{"Content-Type":"application/json"}},method="POST")
context=ssl.create_default_context(cadata=UMN_ROOT_CA_PEM)
# The enrollment endpoint is private UMN infrastructure. Do not send this
# request through NEXORA's outbound HTTPS proxy (CONNECT is rejected with 403).
private_hosts=("signup.api.umn.internal","vgpu.umn.internal","api.umn.internal","admin.umn.internal")
for key in ("NO_PROXY","no_proxy"):
    existing=[item.strip() for item in os.environ.get(key,"").split(",") if item.strip()]
    os.environ[key]=",".join(dict.fromkeys(existing+list(private_hosts)))
# Empty ProxyHandler explicitly bypasses environment proxy variables for this
# request only. TLS verification remains enabled with the UMN Root CA.
opener=urllib.request.build_opener(urllib.request.ProxyHandler({{}}),urllib.request.HTTPSHandler(context=context))
try:
    with opener.open(request,timeout=20) as response: result=json.loads(response.read().decode())
except urllib.error.HTTPError as exc:
    detail=exc.read(2048).decode("utf-8","replace")
    raise RuntimeError("UMN VGPU enrollment endpoint returned HTTP "+str(exc.code)+": "+detail[:500]) from exc
except urllib.error.URLError as exc:
    raise RuntimeError("Could not reach the private UMN VGPU enrollment endpoint directly. Check NEXORA private DNS, routing and UMN Root CA trust: "+str(exc.reason)) from exc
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
os.environ["UMN_VGPU_PROFILE"]=runtime["profile"]; os.environ["UMN_VGPU_MODEL"]=runtime.get("accelerator_model","mtx2080"); os.environ["UMN_VGPU_MEMORY_BUDGET_BYTES"]=str(mem_budget)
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
print("UMN VGPU profile active:",runtime["profile"],"| parallelism:",threads,"| priority:",effective_priority)
print("Configuration saved:",target)
print("UMN VGPU enrollment and profile configuration completed.")
'''

def page(title,body):
    return """<!doctype html><html lang=ro><head><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><meta name=theme-color content='#071426'><meta name=robots content='noindex,nofollow'><title>"""+html.escape(title)+""" · UMN VGPU</title><style>
:root{color-scheme:dark;--bg:#071426;--panel:#0d2035;--line:#1d4058;--mint:#55dccc;--muted:#9bb2c6}*{box-sizing:border-box}html{scroll-behavior:smooth}body{margin:0;background:radial-gradient(ellipse at 18% 0%,#123b50 0,transparent 36%),radial-gradient(ellipse at 90% 30%,#142b50 0,transparent 35%),var(--bg);color:#eaf7ff;font:16px/1.65 system-ui,sans-serif}.wrap{width:min(1120px,calc(100% - 36px));margin:auto}.nav{display:flex;justify-content:space-between;padding:24px 0}.brand{font-weight:900;letter-spacing:3px;color:var(--mint)}.hero{padding:55px 0 35px}.eyebrow{color:var(--mint);letter-spacing:3px;font-size:12px;font-weight:800}.hero h1{font-size:clamp(38px,7vw,72px);line-height:1.04;max-width:850px;margin:12px 0}.gradient{background:linear-gradient(90deg,#fff,var(--mint),#a9baff);background-clip:text;color:transparent}.lead{max-width:780px;color:#b8cde0;font-size:18px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin:28px 0}.panel{padding:23px;border:1px solid var(--line);border-radius:20px;background:linear-gradient(145deg,#10263d,#091a2c);box-shadow:0 18px 50px #0003}.muted{color:var(--muted)}label{display:block;margin:14px 0 6px;color:#c9dce9;font-weight:650}input,select,textarea{width:100%;padding:13px 14px;border:1px solid #31516a;border-radius:11px;background:#071426;color:#effaff;font:inherit}input:focus,select:focus{outline:2px solid #55dccc66;border-color:var(--mint)}button,.button{display:inline-block;border:0;border-radius:12px;padding:13px 20px;background:var(--mint);color:#06212b;font-weight:850;font:inherit;cursor:pointer;text-decoration:none}.secondary{background:#17334b;color:#e8f7ff;border:1px solid #31516a}.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}.check{display:flex;gap:9px;align-items:center}.check input{width:auto}.notice{padding:14px;border-radius:12px;background:#102f40;border:1px solid #2b6671;color:#c8fff6}.error{background:#3a1c2a;border-color:#82445a;color:#ffd9e2}.footer{padding:55px 0;color:var(--muted);font-size:13px}.orb{width:10px;height:10px;border-radius:50%;background:var(--mint);display:inline-block;box-shadow:0 0 20px var(--mint);animation:pulse 2s infinite}.hero-art{height:320px;max-width:760px;margin:36px auto 10px;position:relative;display:grid;place-items:center;overflow:hidden}.core{z-index:2;width:170px;height:170px;border:1px solid #55dccc88;border-radius:50%;display:flex;flex-direction:column;align-items:center;justify-content:center;background:radial-gradient(circle,#1b5360,#0a1c30 68%);box-shadow:0 0 80px #55dccc33,inset 0 0 40px #55dccc22}.core span{letter-spacing:5px;color:#b8d7e8;font-size:12px}.core strong{font-size:38px;letter-spacing:4px;color:var(--mint)}.core small{font-size:9px;letter-spacing:2px;color:#9bb2c6}.orbit{position:absolute;border:1px solid #55dccc55;border-radius:50%;width:270px;height:270px;animation:spin 18s linear infinite}.orbit-two{width:350px;height:220px;transform:rotate(-28deg);animation:spin 24s linear infinite reverse;border-color:#9bb2c655}.chip{position:absolute;padding:8px 13px;border:1px solid #31516a;border-radius:30px;background:#0d2035;color:#cffff8;font-size:11px;letter-spacing:1px;box-shadow:0 8px 28px #0005}.chip-one{top:12%;left:18%}.chip-two{top:18%;right:14%}.chip-three{bottom:16%;left:22%}.chip-four{bottom:13%;right:20%}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0 70px}.stats article{padding:18px;border:1px solid var(--line);border-radius:16px;background:#0c1e31;display:flex;flex-direction:column}.stats strong{font-size:28px;color:var(--mint)}.stats span{font-size:13px;color:var(--muted)}.section{padding:55px 0}.section h2,.closing h2{font-size:clamp(29px,4vw,46px);line-height:1.13;max-width:820px;margin:8px 0 16px}.feature{position:relative;overflow:hidden}.feature-icon{font-size:32px;color:var(--mint)}.feature h3{font-size:23px;margin:6px 0}.feature ul{padding-left:19px;color:#c2d4e2;font-size:14px}.feature li{padding:4px 0}.steps{display:grid;gap:12px;margin-top:28px}.step{display:flex;gap:20px;align-items:flex-start;padding:20px;border:1px solid var(--line);border-radius:16px;background:#0c1e31}.step>b{font-size:23px;color:var(--mint)}.step h3{margin:0 0 4px}.step p{margin:0;color:var(--muted)}.architecture{padding:25px;border:1px solid var(--line);border-radius:20px;background:linear-gradient(145deg,#10263d,#091a2c);text-align:center;margin:25px 0}.arch-node{padding:15px 18px;border:1px solid #31516a;border-radius:12px;background:#0b1c2d;font-weight:700;font-size:14px;flex:1}.arch-node.accent{border-color:var(--mint);color:var(--mint);max-width:560px;margin:auto}.arch-arrow{color:var(--mint);font-size:25px;line-height:1.5}.arch-row{display:flex;gap:10px;margin:10px auto;max-width:900px}.roadmap{display:grid;grid-template-columns:repeat(2,1fr);gap:14px;margin-top:24px}.road{padding:22px;border:1px solid var(--line);border-radius:16px;background:#0c1e31}.road h3{margin:12px 0 6px}.road p{color:var(--muted);margin:0}.road-status{font-size:10px;font-weight:900;letter-spacing:1.5px;color:var(--mint)}.road-status:not(.live){color:#b4c6da}.faq{display:grid;gap:10px}.faq details{padding:17px 19px;border:1px solid var(--line);border-radius:14px;background:#0c1e31}.faq summary{font-weight:750;cursor:pointer}.faq details p{color:var(--muted);margin-bottom:0}.closing{padding:48px 30px;margin:45px 0 20px;border:1px solid #34716f;border-radius:24px;background:radial-gradient(ellipse at 80% 0%,#1a4c55,transparent 55%),#0d2035}.footer{padding:55px 0;color:var(--muted);font-size:13px}@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{50%{opacity:.35;box-shadow:0 0 4px var(--mint)}}@media(max-width:700px){.stats{grid-template-columns:repeat(2,1fr)}.roadmap{grid-template-columns:1fr}.arch-row{flex-direction:column}.hero-art{height:260px}.orbit-two{width:290px;height:190px}.chip-one{left:2%}.chip-two{right:2%}.chip-three{left:3%}.chip-four{right:3%}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}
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

def landing_content():
    """Long-form public UMN VGPU product presentation."""
    return """<section class=hero id=top>
<p class=eyebrow>UMN TECHNOLOGY · VIRTUAL COMPUTE PLATFORM</p>
<h1>Ideile tale merită propriul univers. <span class=gradient>UMN VGPU</span>.</h1>
<p class=lead>Un spațiu virtual unificat pentru inteligență artificială, grafică, proiecte Python și experimente științifice. Configurează-ți instanța, conectează NEXORA și păstrează controlul într-o singură platformă.</p>
<div class=row><a class=button href=/vgpu/sign-up>Începe cu UMN VGPU</a><a class='button secondary' href=/vgpu/login>Intră în cont</a><a class='button secondary' href=#platform>Explorează platforma</a></div>
<div class=hero-art aria-label='UMN VGPU virtual compute visualization'><div class=orbit orbit-one></div><div class=orbit orbit-two></div><div class=core><span>UMN</span><strong>VGPU</strong><small>VIRTUAL COMPUTE</small></div><span class=chip chip-one>AI ENGINE</span><span class=chip chip-two>GRAPHICS</span><span class=chip chip-three>PYTHON</span><span class=chip chip-four>KERNELS</span></div>
</section>
<section class=stats id=platform><article><strong>01</strong><span>Identitate VGPU dedicată</span></article><article><strong>02</strong><span>Conectare securizată NEXORA</span></article><article><strong>03</strong><span>Profiluri configurabile</span></article><article><strong>∞</strong><span>Proiecte fără limite de imaginație</span></article></section>
<section class=section><p class=eyebrow>THE PLATFORM</p><h2>Un univers virtual. Mai multe direcții de lucru.</h2><p class=lead>UMN VGPU aduce împreună fluxurile moderne într-un strat unificat. În loc să configurezi separat fiecare proiect, pornești de la o instanță VGPU și alegi profilul potrivit obiectivului tău.</p>
<div class=grid>
<article class=panel feature><span class=feature-icon>✧</span><p class=eyebrow>01 / INTELLIGENCE</p><h3>AI Compute</h3><p class=muted>Un punct de plecare pentru experimente de machine learning, inferență, procesare tensorială, modele compacte și fluxuri inteligente.</p><ul><li>Profile orientate spre AI și ML</li><li>Politici de precizie configurabile</li><li>Pregătire pentru integrarea framework-urilor</li><li>Notebook-uri Python reproductibile</li></ul></article>
<article class=panel feature><span class=feature-icon>◈</span><p class=eyebrow>02 / VISUAL</p><h3>Graphics & Imaging</h3><p class=muted>Un spațiu dedicat proiectelor vizuale, transformărilor de imagine și experimentelor de procesare grafică.</p><ul><li>Procesare și transformare de imagini</li><li>Experimente 2D și 3D</li><li>Pipeline-uri vizuale modulare</li><li>Profile mixte pentru proiecte creative</li></ul></article>
<article class=panel feature><span class=feature-icon>⌘</span><p class=eyebrow>03 / ENGINEERING</p><h3>Kernel Runtime</h3><p class=muted>Direcția de execuție modulară UMN VGPU: primitive de calcul, operații specializate și componente validate independent.</p><ul><li>Configurații per instanță</li><li>Politici de execuție</li><li>Arhitectură extensibilă</li><li>Runtime unificat în dezvoltare</li></ul></article>
<article class=panel feature><span class=feature-icon>⌁</span><p class=eyebrow>04 / SCIENCE</p><h3>Scientific Workloads</h3><p class=muted>Experimente numerice, analiză de date și proiecte de cercetare într-un mediu coerent și repetabil.</p><ul><li>Python și ecosistemul său</li><li>Precizie FP32, FP16, BF16 și integer</li><li>Profile Balanced, Compute și Mixed</li><li>Configurare adaptată fiecărui proiect</li></ul></article>
</div></section>
<section class=section><p class=eyebrow>HOW IT FITS TOGETHER</p><h2>De la o idee la o instanță conectată.</h2><p class=lead>Experiența este construită în jurul unui flux simplu: identitate proprie, configurare, conectare și administrare.</p>
<div class=steps><article class=step><b>01</b><div><h3>Creezi identitatea</h3><p>Înregistrezi un cont UMN VGPU separat. Confirmarea adresei de e-mail activează accesul la portal.</p></div></article><article class=step><b>02</b><div><h3>Alegi profilul</h3><p>Selectezi direcția proiectului, scopurile, precizia numerică și politica de prioritate.</p></div></article><article class=step><b>03</b><div><h3>Conectezi NEXORA</h3><p>Generezi un script de asociere cu token temporar, unic și de unică folosință. Îl rulezi într-un notebook Python.</p></div></article><article class=step><b>04</b><div><h3>Continui din dashboard</h3><p>Instanța apare în spațiul tău privat, împreună cu profilul și starea ultimei asocieri.</p></div></article></div></section>
<section class=section><p class=eyebrow>DESIGNED AS A SYSTEM</p><h2>O arhitectură modulară, nu o colecție de funcții izolate.</h2><div class=architecture><div class=arch-node>Python / Notebook / API</div><div class=arch-arrow>↓</div><div class='arch-node accent'>UMN VGPU Control Plane</div><div class=arch-arrow>↓</div><div class=arch-row><div class=arch-node>Instance Manager</div><div class=arch-node>Profile Engine</div><div class=arch-node>Security Layer</div></div><div class=arch-arrow>↓</div><div class=arch-row><div class=arch-node>AI Workloads</div><div class=arch-node>Graphics</div><div class=arch-node>Scientific</div><div class=arch-node>Kernels</div></div></div><p class=muted>Componentele sunt separate astfel încât fiecare etapă să poată fi testată și extinsă fără a compromite identitatea, configurarea sau sesiunile existente.</p></section>
<section class=section><p class=eyebrow>CONTROL & TRUST</p><h2>Controlul instanței rămâne la tine.</h2><div class=grid>
<article class=panel><h3>Identitate separată</h3><p class=muted>Conturile UMN VGPU sunt gestionate independent de conturile NEXORA. Datele de autentificare nu sunt partajate între servicii.</p></article>
<article class=panel><h3>Tokenuri de asociere</h3><p class=muted>Fiecare asociere folosește un token aleatoriu, cu expirare și utilizare unică. În baza de date este păstrată doar amprenta tokenului.</p></article>
<article class=panel><h3>Sesiuni protejate</h3><p class=muted>Sesiunile folosesc cookie-uri securizate, token CSRF și stocarea digesturilor, nu a valorilor brute.</p></article>
<article class=panel><h3>Izolare per utilizator</h3><p class=muted>Instanțele, configurările și istoricul de asociere sunt legate de identitatea VGPU care le-a creat.</p></article>
</div></section>
<section class=section><p class=eyebrow>COMPATIBILITY PATH</p><h2>Un ecosistem care crește etapizat.</h2><p class=lead>Compatibilitatea este extinsă incremental, cu verificări înainte ca o integrare să fie prezentată ca disponibilă.</p><div class=roadmap>
<article class=road><span class='road-status live'>DISPONIBIL</span><h3>Identity & Enrollment</h3><p>Cont VGPU, confirmare e-mail, autentificare, configurare de instanță, token unic și asociere NEXORA.</p></article>
<article class=road><span class=road-status>ÎN EXTINDERE</span><h3>Runtime & Scheduling</h3><p>Planificare adaptivă, politici de execuție, cozi de lucru și control unificat al instanțelor.</p></article>
<article class=road><span class=road-status>ÎN DEZVOLTARE</span><h3>AI & Kernel Engines</h3><p>Primitive tensoriale, operații numerice, compilare și integrare progresivă cu framework-uri relevante.</p></article>
<article class=road><span class=road-status>DIRECȚIE VIITOARE</span><h3>Graphics & Advanced APIs</h3><p>Pipeline-uri vizuale și adaptoare compatibile, activate doar după teste funcționale și de performanță.</p></article>
</div></section>
<section class=section><p class=eyebrow>BUILT FOR REAL PROJECTS</p><h2>Ce poți construi cu UMN VGPU?</h2><div class=grid>
<article class=panel><h3>AI experiments</h3><p class=muted>Testează idei, pregătește date, compară precizii și construiește notebook-uri reproductibile.</p></article>
<article class=panel><h3>Image workflows</h3><p class=muted>Organizează transformări, procesare în lot și fluxuri vizuale pentru proiectele tale.</p></article>
<article class=panel><h3>Scientific Python</h3><p class=muted>Structurează experimente, analize și calcule într-o instanță configurată pentru scopul ales.</p></article>
<article class=panel><h3>Prototyping</h3><p class=muted>Leagă rapid un notebook NEXORA de o instanță VGPU și păstrează setările proiectului într-un singur loc.</p></article>
</div></section>
<section class=section><p class=eyebrow>FAQ</p><h2>Întrebări frecvente.</h2><div class=faq>
<details><summary>VGPU este un cont separat de NEXORA?</summary><p>Da. UMN VGPU are propriul sistem de conturi, confirmare e-mail și sesiuni.</p></details>
<details><summary>Cum conectez un notebook?</summary><p>Din dashboard creezi o instanță, copiezi scriptul generat și îl rulezi într-o celulă Python NEXORA. Tokenul este temporar și poate fi folosit o singură dată.</p></details>
<details><summary>Ce se întâmplă dacă tokenul expiră?</summary><p>Asocierea expirată nu poate fi reutilizată. Generează o nouă instanță sau o nouă asociere din portal.</p></details>
<details><summary>Pot avea mai multe instanțe?</summary><p>Da. Dashboard-ul listează instanțele create în contul tău.</p></details>
<details><summary>Toate integrările avansate sunt deja active?</summary><p>Nu. Portalul, identitatea, configurarea și asocierea sunt disponibile. Motoarele și adaptoarele avansate sunt extinse progresiv și vor fi marcate disponibile după validare.</p></details>
</div></section>
<section class=closing><p class=eyebrow>YOUR NEXT WORKSPACE</p><h2>Ideea ta merită propriul spațiu de execuție.</h2><p class=lead>Începe cu UMN VGPU, conectează NEXORA și construiește următorul proiect într-un mediu unificat.</p><div class=row><a class=button href=/vgpu/sign-up>Creează cont VGPU</a><a class='button secondary' href=/vgpu/login>Autentificare</a></div></section>"""

class Portal(Base):
    def get(self):
        user=self.user()
        if user:
            with db_connect() as d: rows=d.execute("SELECT id,label,state,config FROM instances WHERE username=? COLLATE NOCASE ORDER BY created DESC",(user,)).fetchall()
            cards="".join("<article class=panel><h3>"+html.escape(r["label"])+"</h3><p class=muted>"+html.escape(r["id"])+" · "+html.escape(r["state"])+"</p><p>"+html.escape(json.loads(r["config"]).get("accelerator_model","mtx2080").upper()+" · "+json.loads(r["config"])["profile"].upper())+"</p></article>" for r in rows) or "<p class=muted>Nu ai creat încă nicio instanță.</p>"
            self.show("Dashboard",f"<section class=hero><p class=eyebrow>PRIVATE VGPU CONTROL PLANE</p><h1>Bun venit, <span class=gradient>{html.escape(user)}</span>.</h1><p class=lead>Gestionează instanțele tale UMN VGPU și asociază-le unui notebook NEXORA.</p><div class=row><a class=button href='/vgpu/create'>＋ Create VGPU</a><a class='button secondary' href='/vgpu/logout'>Deconectare</a></div></section><h2>Instanțele tale</h2><div class=grid>{cards}</div>")
            return
        self.show("UMN VGPU",landing_content())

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
        self.show("Configurează VGPU",f"""<section class=hero><p class=eyebrow>VGPU INSTANCE BUILDER</p><h1>Configurează <span class=gradient>noua instanță VGPU</span>.</h1><p class=lead>Alege profilul și direcția proiectului. Setările sunt salvate separat pentru instanța ta și aplicate la conectarea notebook-ului.</p></section><form class=panel method=post action=/vgpu/create>{self.csrf_field()}<label>Numele instanței</label><input name=label maxlength=48 value='My VGPU'><label>Model accelerator virtual</label><select name=accelerator_model><option value=mtx2080>vGPU MTX 2080 — Compute Extreme</option><option value=mtx3060>vGPU MTX 3060 — Compute + AI Image + AI Video</option></select><p class=muted>Ambele modele sunt virtuale, rulează exclusiv pe CPU și sunt gratuite. MTX 2080 nu include generare AI de imagini/video.</p><label>Profil VGPU</label><select name=profile><option value=balanced>Balanced</option><option value=compute>Compute</option><option value=ai>AI</option><option value=graphics>Graphics</option><option value=mixed>Mixed</option></select><label>Scopuri (multiple)</label><div class=grid><label class=check><input type=checkbox name=purposes value=ai> AI / ML</label><label class=check><input type=checkbox name=purposes value=graphics> Grafică 2D/3D</label><label class=check><input type=checkbox name=purposes value=scientific> Științific</label><label class=check><input type=checkbox name=purposes value=python checked> Python</label><label class=check><input type=checkbox name=purposes value=image> Imagini</label><label class=check><input type=checkbox name=purposes value=video> Video</label></div><label>Precizie numerică</label><select name=precision><option value=auto>Auto</option><option value=fp32>FP32</option><option value=fp16>FP16 (dacă există kernel compatibil)</option><option value=bf16>BF16 (dacă există kernel compatibil)</option><option value=int8>INT8</option><option value=int4>INT4</option></select><label>Prioritate</label><select name=priority><option value=low>Low</option><option value=normal selected>Normal</option><option value=high>High</option></select><label>Paralelism</label><select name=threads><option value=auto>Auto</option><option>1</option><option>2</option><option>4</option><option>8</option><option>16</option><option>32</option></select><p class=notice>Profilul selectat va fi verificat la conectarea instanței VGPU în NEXORA.</p><button>Create VGPU instance</button></form>""")
    def post(self):
        user=self.user()
        if not user: self.redirect("/vgpu/login"); return
        if not self.csrf_ok(): self.set_status(403); self.show("Sesiune expirată","<div class=notice>Reîncarcă formularul.</div>"); return
        payload={"label":self.get_body_argument("label","My VGPU"),"accelerator_model":self.get_body_argument("accelerator_model","mtx2080"),"profile":self.get_body_argument("profile","balanced"),"purposes":self.get_body_arguments("purposes",[]) or ["general"],"precision":self.get_body_argument("precision","auto"),"priority":self.get_body_argument("priority","normal"),"threads":self.get_body_argument("threads","auto")}
        try: iid,token,config=create_instance(user,payload)
        except ValueError as e: self.set_status(400); self.show("Configurație invalidă","<div class='notice error'>"+html.escape(str(e))+"</div>"); return
        script=enrollment_script(token)
        body=f"""<section class=hero><p class=eyebrow>INSTANCE CREATED · {html.escape(iid)}</p><h1>Conectează <span class=gradient>NEXORA</span>.</h1><p class=lead>Rulează scriptul într-o celulă Python. Codul este temporar și de unică folosință.</p></section><section class=panel><p class=notice>Accelerator: {config["accelerator_model"].upper()} · Profil: {config["profile"]} · Precizie: {config["precision"]} · Prioritate: {config["priority"]}</p><textarea id=script readonly style='width:100%;min-height:320px;font:13px/1.5 monospace'>{html.escape(script)}</textarea><p class=row><button type=button id=copy>Copiază scriptul Python</button><a class='button secondary' href=/vgpu>Dashboard</a></p><script>document.getElementById('copy').addEventListener('click',()=>navigator.clipboard.writeText(document.getElementById('script').value).then(()=>document.getElementById('copy').textContent='Copiat!'))</script><p class=muted>Tokenul expiră în 60 de minute. Nu îl publica.</p></section>"""
        self.show("Asociază notebook-ul",body)

class EnrollAPI(Base):
    def post(self):
        try:
            if self.request.headers.get("Content-Type","").split(";")[0].lower()!="application/json": raise ValueError("Content-Type must be application/json.")
            p=json.loads(self.request.body or b"{}"); result=enroll(p.get("token",""),p.get("machine",{}),p.get("driver"))
            self.set_header("Content-Type","application/json"); self.finish(json.dumps({"ok":True,**result}))
        except (ValueError,json.JSONDecodeError) as e:
            self.set_status(400); self.finish(json.dumps({"ok":False,"error":str(e)}))
        except Exception:
            self.set_status(500); self.finish(json.dumps({"ok":False,"error":"enrollment_internal_error"}))

def routes():
    init_db()
    return [(r"/",Portal),(r"/vgpu/?",Portal),(r"/vgpu/sign-up",Signup),(r"/vgpu/verify-email",Verify),(r"/vgpu/login",Login),(r"/vgpu/logout",Logout),(r"/vgpu/create",Create),(r"/vgpu/api/enroll",EnrollAPI)]
