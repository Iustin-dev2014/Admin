from __future__ import annotations
import base64,hashlib,hmac,json,logging,os,re,secrets,sqlite3,threading,time,io,zipfile
from contextlib import contextmanager
from pathlib import Path
import requests
from flask import Blueprint,abort,current_app,jsonify,redirect,render_template,request,session
try:
 from .umn_personal_runner_admin import github_app_token,_github_headers,_runner_repository_branch,configured_personal_runner_repositories,_runner_repo_registry,tailscale_peer_snapshot
except ImportError:
 from umn_personal_runner_admin import github_app_token,_github_headers,_runner_repository_branch,configured_personal_runner_repositories,_runner_repo_registry,tailscale_peer_snapshot
ROOT=Path(__file__).resolve().parents[1]
DB=Path(os.environ.get("UMN_NEXORA_DB_PATH",ROOT/"runtime"/"umn-cloud-data"/"nexora"/"nexora.sqlite3"))
WF=".github/workflows/umn-pc-runner.yml"; WFN="umn-pc-runner.yml"; ROUNDS=310000
bp=Blueprint("umn_pc_portal",__name__); LOCK=threading.RLock(); SSH_KEY_LOCK=threading.RLock(); ATTEMPTS={}
ID_RE=re.compile(r"^[a-f0-9]{24}$"); TOKEN_RE=re.compile(r"^[A-Za-z0-9_-]{40,100}$")
@contextmanager
def db():
 DB.parent.mkdir(parents=True,exist_ok=True)
 connection=sqlite3.connect(DB,timeout=25)
 connection.row_factory=sqlite3.Row
 try:
  connection.execute("PRAGMA journal_mode=WAL")
  connection.execute("PRAGMA foreign_keys=ON")
  yield connection
  connection.commit()
 except Exception:
  connection.rollback()
  raise
 finally:
  connection.close()
def init_db():
 with db() as c:
  c.executescript("""CREATE TABLE IF NOT EXISTS pc_instances(id TEXT PRIMARY KEY,username TEXT NOT NULL COLLATE NOCASE,display_name TEXT NOT NULL,os TEXT NOT NULL CHECK(os='windows'),memory_gib INTEGER NOT NULL CHECK(memory_gib BETWEEN 1 AND 16),vcpu INTEGER NOT NULL CHECK(vcpu BETWEEN 1 AND 4),state TEXT NOT NULL,repository TEXT NOT NULL,request_id TEXT NOT NULL DEFAULT '',workflow_run_id INTEGER,tailscale_ip TEXT NOT NULL DEFAULT '',session_token_hash TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL,error TEXT NOT NULL DEFAULT ''); CREATE INDEX IF NOT EXISTS pc_owner_idx ON pc_instances(username,created_at DESC); CREATE TABLE IF NOT EXISTS pc_auth_audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,action TEXT NOT NULL,created_at INTEGER NOT NULL,remote_ip TEXT NOT NULL DEFAULT '');""")
def now(): return int(time.time())
def account(identity):
 identity=str(identity or "").strip()
 if not identity or len(identity)>256:return None
 with db() as c:return c.execute("SELECT username,email,password_salt,password_hash,status,email_verified_at FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",(identity,identity)).fetchone()
def pw_ok(row,password):
 if not row or not isinstance(password,str) or not password or len(password)>256:return False
 salt,stored=bytes(row["password_salt"] or b""),bytes(row["password_hash"] or b"")
 if len(salt)!=16 or len(stored)!=32:return False
 return hmac.compare_digest(hashlib.pbkdf2_hmac("sha256",password.encode(),salt,ROUNDS,dklen=32),stored)
def banned(name):
 with db() as c:r=c.execute("SELECT status,expires_at FROM sanctions WHERE username=? COLLATE NOCASE",(name,)).fetchone()
 return bool(r and str(r["status"]).lower() in {"banned","suspended"} and (r["expires_at"] is None or int(r["expires_at"])>now()))
def csrf(p):
 a=str(session.get("pc_csrf") or "");b=str(p.get("csrf") or request.headers.get("X-PC-CSRF") or "")
 return bool(a and b and hmac.compare_digest(a,b))
def who():
 n=str(session.get("pc_username") or "")
 if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,31}",n):abort(401)
 return n
def owned(pid,name):
 with db() as c:return c.execute("SELECT * FROM pc_instances WHERE id=? AND username=? COLLATE NOCASE",(pid,name)).fetchone()
def pc_configured_repositories():
 try:
  registry=_runner_repo_registry()
 except Exception:
  logging.getLogger("umn-pc-portal").exception("PC workflow repository registry could not be read.")
  return []
 values=[]
 for key,item in (registry.get("repositories") or {}).items():
  if not isinstance(item,dict) or not item.get("managed",True):continue
  if str(item.get("pc_workflow_path") or "")!=WF:continue
  repo=str(item.get("repository") or key).strip()
  if repo and repo not in values:values.append(repo)
 return sorted(values,key=str.lower)

def public(r):return {k:r.get(k) for k in ("id","display_name","os","memory_gib","vcpu","state","workflow_run_id","created_at","updated_at","error")}
def admin_inventory():
 with db() as c:rows=c.execute("SELECT * FROM pc_instances ORDER BY created_at DESC LIMIT 200").fetchall()
 items=[]
 for row in rows:
  d=refreshed(row)
  run_id=int(d.get("workflow_run_id") or 0)
  repository=str(d.get("repository") or "")
  items.append({
   **public(d),
   "username":str(d.get("username") or ""),
   "repository":repository,
   "request_id":str(d.get("request_id") or ""),
   "tailscale_ip":str(d.get("tailscale_ip") or ""),
   "workflow_status":str(d.get("workflow_status") or ""),
   "workflow_conclusion":str(d.get("workflow_conclusion") or ""),
   "workflow_url":f"https://github.com/{repository}/actions/runs/{run_id}" if run_id and re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+",repository) else "",
  })
 return items
def ssh_pub():
 with SSH_KEY_LOCK:
  d=ROOT/"runtime"/"pc-ssh"
  d.mkdir(parents=True,exist_ok=True)
  pr=d/"admin_ed25519"
  pu=d/"admin_ed25519.pub"
  from cryptography.hazmat.primitives.asymmetric import ed25519
  from cryptography.hazmat.primitives import serialization
  if pr.is_file():
   private_bytes=pr.read_bytes()
   if private_bytes.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
    key=serialization.load_ssh_private_key(private_bytes,password=None)
   else:
    key=serialization.load_pem_private_key(private_bytes,password=None)
   if not isinstance(key,ed25519.Ed25519PrivateKey):
    raise RuntimeError("Stored UMN PC SSH key is not an Ed25519 private key.")
   os.chmod(pr,0o600)
  else:
   key=ed25519.Ed25519PrivateKey.generate()
   private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,serialization.NoEncryption())
   fd=os.open(pr,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
   with os.fdopen(fd,"wb") as stream:stream.write(private)
  public=key.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH)+b" umn-admin-pc"
  temporary=pu.with_suffix(".pub.tmp")
  temporary.write_bytes(public)
  os.chmod(temporary,0o600)
  os.replace(temporary,pu)
  return pr.read_text(),public.decode()

def checked(r,codes,what):
 if r.status_code not in codes:
  try:m=r.json().get("message","")
  except Exception:m=r.text[:200]
  raise RuntimeError(f"{what} failed HTTP {r.status_code}: {m}")
 return r.json() if r.content else {}
def read_pc_public_key_artifact(raw):
 try:
  with zipfile.ZipFile(io.BytesIO(raw)) as archive:
   names=[name for name in archive.namelist() if not name.endswith("/") and name.replace("\\\\","/").rsplit("/",1)[-1].lower()=="pc-public.json"]
   if len(names)!=1:
    raise RuntimeError(f"Invalid PC public-key artifact: expected exactly one pc-public.json, found {len(names)}.")
   info=archive.getinfo(names[0])
   if info.file_size<=0 or info.file_size>65536:
    raise RuntimeError("Invalid PC public-key artifact: JSON payload size is outside the permitted range.")
   try:
    pdata=json.loads(archive.read(info).decode("utf-8"))
   except (UnicodeDecodeError,json.JSONDecodeError) as exc:
    raise RuntimeError("Invalid PC public-key artifact: malformed UTF-8 JSON payload.") from exc
 except zipfile.BadZipFile as exc:
  raise RuntimeError("Invalid PC public-key artifact: downloaded file is not a valid ZIP archive.") from exc
 if not isinstance(pdata,dict):
  raise RuntimeError("Invalid PC public-key artifact: payload must be a JSON object.")
 pem=pdata.get("public_key_pem")
 if not isinstance(pem,str) or not pem.strip():
  raise RuntimeError("Invalid PC public-key artifact: public_key_pem is missing.")
 from cryptography.hazmat.primitives import serialization
 from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
 try:
  public_key=serialization.load_pem_public_key(pem.encode("ascii"))
 except (UnicodeEncodeError,ValueError,TypeError) as exc:
  raise RuntimeError("Invalid PC public-key artifact: public_key_pem is not a valid PEM public key.") from exc
 if not isinstance(public_key,RSAPublicKey) or public_key.key_size<3072:
  raise RuntimeError("Invalid PC public-key artifact: an RSA public key of at least 3072 bits is required.")
 return pdata,public_key
def deliver(repo,rid,pid,private):
 token=github_app_token(repo,{"actions":"read","contents":"write"});h=_github_headers(token);base=f"https://api.github.com/repos/{repo}"
 wf=checked(requests.get(base+"/actions/workflows/"+WFN,headers=h,timeout=20),(200,),"PC workflow lookup")
 wid=int(wf.get("id") or 0)
 if not wid or wf.get("path")!=WF:raise RuntimeError("PC workflow identity mismatch.")
 deadline=time.monotonic()+260;run=None;art=None;url=base+"/actions/runs"
 while time.monotonic()<deadline:
  runs=checked(requests.get(url,headers=h,params={"per_page":50},timeout=20),(200,),"PC run lookup")
  matches=[x for x in runs.get("workflow_runs",[]) if int(x.get("workflow_id") or 0)==wid and rid in str(x.get("display_title") or x.get("name") or "") and x.get("status") in {"queued","in_progress","waiting","requested","pending"}]
  if matches:
   run=max(matches,key=lambda x:str(x.get("created_at") or ""));runid=int(run["id"])
   with db() as c:c.execute("UPDATE pc_instances SET workflow_run_id=?,state='starting',updated_at=? WHERE id=?",(runid,now(),pid))
   arts=checked(requests.get(url+"/"+str(runid)+"/artifacts",headers=h,params={"per_page":100},timeout=20),(200,),"PC artifacts")
   art=next((x for x in arts.get("artifacts",[]) if x.get("name")=="pc-public-key-"+rid and not x.get("expired")),None)
   if art:break
  time.sleep(4)
 if not run or not art:raise TimeoutError("Windows runner did not publish its ephemeral RSA key.")
 archive_response=requests.get(base+"/actions/artifacts/"+str(art["id"])+"/zip",headers=h,timeout=30)
 if archive_response.status_code!=200:raise RuntimeError(f"PC key artifact download failed HTTP {archive_response.status_code}.")
 pdata,pub=read_pc_public_key_artifact(archive_response.content)
 runid=int(run["id"])
 if pdata.get("request_id")!=rid or int(pdata.get("workflow_run_id") or 0)!=runid:raise RuntimeError("PC public key is not run-bound.")
 from cryptography.hazmat.primitives import hashes
 from cryptography.hazmat.primitives.asymmetric import padding
 try:
  try:from .umn_tailscale_auth import make_tailscale_authkey
  except ImportError:from umn_tailscale_auth import make_tailscale_authkey
 except ImportError as e:raise RuntimeError("Tailscale auth-key issuer unavailable.") from e
 key=make_tailscale_authkey("UMN Windows PC",target_tag="tag:umn-instance")
 cipher=pub.encrypt(key.encode(),padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=None));key=""
 branch="umn-pc-auth-"+rid
 ref=checked(requests.get(base+"/git/ref/heads/"+_runner_repository_branch(repo),headers=h,timeout=20),(200,),"PC base ref")
 checked(requests.post(base+"/git/refs",headers=h,json={"ref":"refs/heads/"+branch,"sha":ref["object"]["sha"]},timeout=20),(201,),"PC key branch")
 data={"request_id":rid,"workflow_run_id":runid,"ciphertext_b64":base64.b64encode(cipher).decode()}
 checked(requests.put(base+"/contents/umn-pc-auth/"+rid+".json",headers=h,json={"message":"Publish encrypted one-use Windows PC key","content":base64.b64encode(json.dumps(data,separators=(",",":")).encode()).decode(),"branch":branch},timeout=20),(200,201),"PC key publication")
 with db() as c:c.execute("UPDATE pc_instances SET workflow_run_id=?,state='starting',updated_at=? WHERE id=?",(runid,now(),pid))
 deadline=time.monotonic()+210
 while time.monotonic()<deadline:
  try:
   snap=tailscale_peer_snapshot();peer=next((p for p in (snap.get("Peer") or {}).values() if isinstance(p,dict) and str(p.get("HostName") or "").split(".")[0]==f"umn-pc-{runid}" and p.get("Online") is True and "tag:umn-instance" in (p.get("Tags") or [])),None)
   if peer:
    ip=next((str(v) for v in peer.get("TailscaleIPs",[]) if str(v).startswith("100.")),"")
    if ip:
     with db() as c:c.execute("UPDATE pc_instances SET state='ready',tailscale_ip=?,updated_at=?,error='' WHERE id=?",(ip,now(),pid))
     requests.delete(base+"/git/refs/heads/"+branch,headers=h,timeout=15);return
  except Exception:logging.getLogger("umn-pc-portal").debug("Waiting for PC tailnet registration.",exc_info=True)
  time.sleep(5)
 raise TimeoutError("Windows PC did not register in Tailscale.")
def dispatch(pc):
 repo=pc["repository"];tok=github_app_token(repo,{"actions":"write","contents":"read"});h=_github_headers(tok);private,pub=ssh_pub();rid=secrets.token_hex(12)
 import ipaddress
 admin=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()
 try:
  ip=ipaddress.ip_address(admin)
  if ip.version!=4 or ip not in ipaddress.ip_network("100.64.0.0/10"):raise ValueError()
 except ValueError as e:raise RuntimeError("Admin Node Tailscale IP unavailable.") from e
 base=f"https://api.github.com/repos/{repo}"
 checked(requests.post(base+"/actions/workflows/"+WFN+"/dispatches",headers=h,json={"ref":_runner_repository_branch(repo),"inputs":{"request_id":rid,"admin_tailscale_ip":admin,"memory_gib":str(pc["memory_gib"]),"vcpu":str(pc["vcpu"]),"session_minutes":"340","ssh_public_key":pub}},timeout=20),(204,),"PC workflow dispatch")
 with db() as c:c.execute("UPDATE pc_instances SET state='queued',request_id=?,updated_at=? WHERE id=?",(rid,now(),pc["id"]))
 def worker():
  try:deliver(repo,rid,pc["id"],private)
  except Exception as e:
   logging.getLogger("umn-pc-portal").exception("PC provisioning failed.")
   with db() as c:c.execute("UPDATE pc_instances SET state='error',error=?,updated_at=? WHERE id=?",(f"{type(e).__name__}: {str(e)[:400]}",now(),pc["id"]))
 threading.Thread(target=worker,name="pc-key-"+rid,daemon=True).start()
def refreshed(row):
 d=dict(row)
 if d["state"] not in {"queued","starting","ready","stopping"} or not d.get("workflow_run_id"):return d
 try:
  snap=tailscale_peer_snapshot();rid=int(d["workflow_run_id"])
  peer=next((x for x in (snap.get("Peer") or {}).values() if isinstance(x,dict) and str(x.get("HostName") or "").split(".")[0]==f"umn-pc-{rid}" and "tag:umn-instance" in (x.get("Tags") or [])),None)
  online=bool(peer and peer.get("Online") is True)
  if online and d["state"]!="stopping":
   ip=next((str(v) for v in peer.get("TailscaleIPs",[]) if str(v).startswith("100.")),"")
   if ip:
    with db() as c:c.execute("UPDATE pc_instances SET state='ready',tailscale_ip=?,updated_at=?,error='' WHERE id=?",(ip,now(),d["id"]))
    d.update(state="ready",tailscale_ip=ip,updated_at=now(),error="")
   return d
  if now()-int(d.get("updated_at") or 0)<15:return d
  token=github_app_token(d["repository"],{"actions":"read"})
  response=requests.get(f"https://api.github.com/repos/{d['repository']}/actions/runs/{rid}",headers=_github_headers(token),timeout=12)
  if response.status_code!=200:
   logging.getLogger("umn-pc-portal").warning("GitHub run status lookup for PC %s returned HTTP %s.",d["id"],response.status_code)
   return d
  run=response.json()
  status=str(run.get("status") or "").lower()
  conclusion=str(run.get("conclusion") or "").lower()
  d["workflow_status"]=status
  d["workflow_conclusion"]=conclusion
  if status=="completed":
   new_state="stopped" if conclusion in {"success","cancelled","neutral","skipped"} else "error"
   error="" if new_state=="stopped" else "Windows workflow ended: "+(conclusion or "unknown conclusion")
   with db() as c:c.execute("UPDATE pc_instances SET state=?,tailscale_ip='',session_token_hash='',error=?,updated_at=? WHERE id=?",(new_state,error,now(),d["id"]))
   d.update(state=new_state,tailscale_ip="",session_token_hash="",error=error,updated_at=now())
  else:
   if d["state"]=="ready":
    with db() as c:c.execute("UPDATE pc_instances SET state='starting',tailscale_ip='',updated_at=? WHERE id=?",(now(),d["id"]))
    d.update(state="starting",tailscale_ip="",updated_at=now())
   elif d["state"] in {"queued","starting","stopping"}:
    with db() as c:c.execute("UPDATE pc_instances SET updated_at=? WHERE id=?",(now(),d["id"]))
    d["updated_at"]=now()
 except Exception:logging.getLogger("umn-pc-portal").debug("PC state refresh failed.",exc_info=True)
 return d

def register_pc_portal(app):init_db();app.register_blueprint(bp)

@bp.after_request
def pc_response_headers(response):
 response.headers["Cache-Control"]="no-store, private, max-age=0"
 response.headers["Pragma"]="no-cache"
 response.headers["Vary"]="Cookie"
 response.headers["X-Content-Type-Options"]="nosniff"
 response.headers["Referrer-Policy"]="same-origin"
 return response

@bp.errorhandler(401)
def pc_unauthorized(error):
 return jsonify(ok=False,error="Sesiunea UMN PC a expirat. Autentifică-te din nou."),401

@bp.errorhandler(403)
def pc_forbidden(error):
 return jsonify(ok=False,error="Cererea a fost refuzată. Reîncarcă pagina și încearcă din nou."),403

@bp.get("/")
def root():return redirect("/home",302)
@bp.get("/home")
def home():
 if session.get("pc_username"):return redirect("/dashboard")
 return render_template("pc_home.html",signup_url="https://signup.api.umn.internal/nexora/sign-up")
@bp.get("/sign-up")
def signup():return redirect("https://signup.api.umn.internal/nexora/sign-up",302)
@bp.post("/auth/login")
def login():
 p=request.get_json(silent=True) or request.form.to_dict();identity=str(p.get("identity") or "").strip();remote=request.headers.get("X-Forwarded-For",request.remote_addr or "unknown").split(",")[0].strip()[:64];t=time.time()
 with LOCK:
  a=[x for x in ATTEMPTS.get(remote,[]) if t-x<900]
  if len(a)>=12:return jsonify(ok=False,error="Prea multe încercări. Încearcă din nou în 15 minute."),429
  a.append(t);ATTEMPTS[remote]=a
 row=account(identity);password=p.get("password")
 if not row or str(row["status"]).lower()!="active" or int(row["email_verified_at"] or 0)<=0 or not pw_ok(row,password) or banned(str(row["username"])):return jsonify(ok=False,error="Date de autentificare invalide sau cont inactiv."),401
 session.clear();session["pc_username"]=str(row["username"]);session["pc_csrf"]=secrets.token_urlsafe(32)
 with db() as c:c.execute("INSERT INTO pc_auth_audit(username,action,created_at,remote_ip) VALUES(?,?,?,?)",(row["username"],"login",now(),remote))
 return jsonify(ok=True,redirect="/dashboard",csrf=session["pc_csrf"])
@bp.post("/auth/logout")
def logout():
 p=request.get_json(silent=True) or {}
 if not csrf(p):abort(403)
 session.clear();return jsonify(ok=True)
@bp.get("/dashboard")
def dashboard():return render_template("pc_dashboard.html",username=who(),csrf=session["pc_csrf"])
@bp.get("/api/pcs")
def list_pcs():
 with db() as c:rows=c.execute("SELECT * FROM pc_instances WHERE username=? COLLATE NOCASE ORDER BY created_at DESC",(who(),)).fetchall()
 return jsonify(ok=True,pcs=[public(refreshed(r)) for r in rows])
@bp.post("/api/pcs")
def create_pc():
 name=who();p=request.get_json(silent=True) or {}
 if not csrf(p):abort(403)
 try:ram=int(p.get("memory_gib",8));cpu=int(p.get("vcpu",2))
 except (ValueError,TypeError):return jsonify(ok=False,error="RAM și vCPU trebuie să fie întregi."),400
 if str(p.get("os") or "windows")!="windows":return jsonify(ok=False,error="macOS și Ubuntu sunt Coming Soon."),400
 if not 1<=ram<=16 or not 1<=cpu<=4:return jsonify(ok=False,error="Selectează 1–16 GB RAM și 1–4 vCPU."),400
 repos=pc_configured_repositories()
 if not repos:return jsonify(ok=False,error="No repository is configured for the UMN Windows PC workflow. Run the Personal Runner repository wizard first."),503
 with db() as c:
  active=c.execute("SELECT COUNT(*) FROM pc_instances WHERE username=? COLLATE NOCASE AND state NOT IN ('stopped','deleted')",(name,)).fetchone()[0]
  if active>=2:return jsonify(ok=False,error="Maximum two active PC instances per account."),409
  pid=secrets.token_hex(12);label=str(p.get("name") or "My Windows PC").strip()[:48] or "My Windows PC"
  c.execute("INSERT INTO pc_instances(id,username,display_name,os,memory_gib,vcpu,state,repository,created_at,updated_at) VALUES(?,?,?,'windows',?,?,'created',?,?,?)",(pid,name,label,ram,cpu,repos[0],now(),now()))
 return jsonify(ok=True,pc={"id":pid,"display_name":label,"os":"windows","memory_gib":ram,"vcpu":cpu,"state":"created"}),201
@bp.post("/api/pcs/<pid>/start")
def start_pc(pid):
 name=who();p=request.get_json(silent=True) or {}
 if not csrf(p):abort(403)
 row=owned(pid,name)
 if not row:abort(404)
 if row["state"] in {"queued","starting","ready","dispatching"}:return jsonify(ok=True,state=row["state"])
 token=secrets.token_urlsafe(36)
 with db() as c:c.execute("UPDATE pc_instances SET state='dispatching',session_token_hash=?,tailscale_ip='',workflow_run_id=NULL,error='',updated_at=? WHERE id=?",(hashlib.sha256(token.encode()).hexdigest(),now(),pid))
 try:dispatch(dict(row))
 except Exception as e:
  with db() as c:c.execute("UPDATE pc_instances SET state='error',error=?,updated_at=? WHERE id=?",(f"{type(e).__name__}: {str(e)[:400]}",now(),pid))
  return jsonify(ok=False,error="PC start failed. Consultă logurile Admin Node."),503
 return jsonify(ok=True,state="queued",session_url=f"/session/{pid}/{token}/queue"),202
@bp.get("/api/pcs/<pid>/status")
def status(pid):
 r=owned(pid,who())
 if not r:abort(404)
 return jsonify(ok=True,pc=public(refreshed(r)))
@bp.post("/api/pcs/<pid>/stop")
def stop(pid):
 r=owned(pid,who());p=request.get_json(silent=True) or {}
 if not r:abort(404)
 if not csrf(p):abort(403)
 run=int(r["workflow_run_id"] or 0)
 if run:
  tok=github_app_token(r["repository"],{"actions":"write"})
  res=requests.post(f"https://api.github.com/repos/{r['repository']}/actions/runs/{run}/cancel",headers=_github_headers(tok),timeout=20)
  if res.status_code not in (202,409):return jsonify(ok=False,error=f"GitHub stop failed HTTP {res.status_code}."),503
 state="stopping" if run else "stopped"
 with db() as c:c.execute("UPDATE pc_instances SET state=?,session_token_hash='',updated_at=? WHERE id=?",(state,now(),pid))
 return jsonify(ok=True,state=state),202
@bp.get("/session/<pid>/<token>/queue")
def queue(pid,token):
 r=owned(pid,who())
 if not r or not TOKEN_RE.fullmatch(token) or not hmac.compare_digest(str(r["session_token_hash"]),hashlib.sha256(token.encode()).hexdigest()):abort(404)
 return render_template("pc_queue.html",pc_id=pid,token=token)
@bp.get("/session/<pid>/<token>/")
def session_root(pid,token):return redirect(f"/session/{pid}/{token}/queue",302)
@bp.get("/pc/internal/auth")
def proxy_auth():
 if request.remote_addr not in {"127.0.0.1","::1"}:abort(404)
 uri=str(request.headers.get("X-Original-URI") or "");name=str(session.get("pc_username") or "")
 m=re.match(r"^/session/([a-f0-9]{24})/([A-Za-z0-9_-]{40,100})/(?!queue(?:/|$))(?P<path>.*)$",uri)
 if not name or not m:abort(401)
 pid,tok,path=m.groups();safe_path=path.split("?",1)[0]
 if not safe_path or "\\" in safe_path or any(part in {".",".."} for part in safe_path.split("/")):abort(401)
 r=owned(pid,name)
 if not r or r["state"]!="ready" or not r["tailscale_ip"] or not hmac.compare_digest(str(r["session_token_hash"]),hashlib.sha256(tok.encode()).hexdigest()):abort(401)
 out=current_app.response_class(status=204);out.headers["X-PC-Upstream"]=str(r["tailscale_ip"])+":6080";return out
