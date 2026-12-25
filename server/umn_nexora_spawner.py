"""NEXORA gVisor spawner and ephemeral One-Shot executor."""
from __future__ import annotations
import asyncio, base64, hashlib, ipaddress, json, logging, os, pwd, re, secrets, shlex, sqlite3, subprocess, time
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from jupyterhub.spawner import Spawner
from tornado.web import HTTPError

ROOT=Path(__file__).resolve().parents[1]
REGISTRY=Path(os.environ.get("UMN_INSTANCE_REGISTRY_PATH",ROOT/"database"/"instances.json"))
NEXORA_ROOT=Path(os.environ.get("UMN_NEXORA_DATA_DIR",ROOT/"runtime"/"umn-cloud-data"/"nexora"))
IMAGE=os.environ.get("UMN_NEXORA_IMAGE","umn-nexora:2026.12.21-r29-vgpu-hybrid-3.0")
PUBLIC_URL=os.environ.get("UMN_NEXORA_PUBLIC_URL","https://nexora.umn.internal").rstrip("/")
ADMIN_IP=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()
PROXY_PORT=int(os.environ.get("UMN_NEXORA_PROXY_PORT","3128"))
# Fixed NEXORA CPU policy by runner class.
DEFAULT_CPUS=3.0
PERSONAL_RUNNER_CPUS=4.0
DEFAULT_MEMORY=os.environ.get("UMN_NEXORA_DEFAULT_MEMORY","16g")
WORKSPACE_LIMIT=os.environ.get("UMN_NEXORA_WORKSPACE_LIMIT","10g")
SNAPSHOT_SECONDS=int(os.environ.get("UMN_NEXORA_SNAPSHOT_SECONDS","60"))
CPU_STOP_SECONDS=int(os.environ.get("UMN_NEXORA_CPU_STOP_SECONDS","0"))
MAX_ARCHIVE_BYTES=11*1024*1024*1024  # 10 GiB workspace plus tar/gzip overhead; streamed without full-memory buffering
HOST_RESERVE_MIB=2560
MAX_CONTAINER_MEMORY_GIB=16
MIN_CONTAINER_MEMORY_GIB=16
GH_KEY=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").replace("\\r\\n","\n").replace("\\n","\n")
if not GH_KEY and os.environ.get("UMN_GH_APP_PRIVATE_KEY_B64"):
 GH_KEY=base64.b64decode(os.environ["UMN_GH_APP_PRIVATE_KEY_B64"]).decode("utf-8")
ROOT_CA_PATH=Path(os.environ.get("UMN_ROOT_CA_CERT_PATH",ROOT/"runtime"/"umn-root-ca.crt"))
VGPU_MODEL_CACHE_ROOT=Path(os.environ.get("UMN_NEXORA_VGPU_MODELS_CACHE","/var/lib/umn-nexora/vgpu-models"))
VGPU_MODEL_REQUIRED_FREE_KIB=15_000_000

class RunnerIneligibleError(RuntimeError):
 pass

def safe(v,n=40): return re.sub(r"[^a-zA-Z0-9_.-]","-",str(v or "user"))[:n] or "user"
def _subprocess_env():
 # systemd deliberately starts services with a minimal environment. Tailscale
 # SSH still needs a resolvable home/XDG config directory even when HOME was
 # stripped; derive the service account home instead of assuming an interactive
 # shell environment.
 env=os.environ.copy()
 try: account_home=pwd.getpwuid(os.getuid()).pw_dir
 except (KeyError, OSError): account_home=str(ROOT/"runtime"/"umn-process-home")
 home=env.get("HOME","").strip() or account_home
 if not home or not Path(home).is_dir():
  home=str(ROOT/"runtime"/"umn-process-home")
  Path(home).mkdir(parents=True,exist_ok=True,mode=0o700)
 env["HOME"]=home
 config=env.get("XDG_CONFIG_HOME","").strip() or str(Path(home)/".config")
 cache=env.get("XDG_CACHE_HOME","").strip() or str(Path(home)/".cache")
 Path(config).mkdir(parents=True,exist_ok=True,mode=0o700)
 Path(cache).mkdir(parents=True,exist_ok=True,mode=0o700)
 env["XDG_CONFIG_HOME"]=config
 env["XDG_CACHE_HOME"]=cache
 return env
def run(args,input_data=None,timeout=180,check=True):
 r=subprocess.run(args,input=input_data,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,env=_subprocess_env())
 if check and r.returncode: raise RuntimeError((r.stderr or r.stdout).decode("utf-8","replace")[-2500:])
 return r
def _remote_runner_ssh_args(runner,script):
 # The UMN tailnet SSH policy authorizes the root login for tagged ephemeral
 # runners. Do not substitute the GitHub Actions Unix account: Tailscale SSH
 # evaluates the requested remote user against its own SSH policy.
 return ["tailscale","ssh",f"root@{runner['id']}","bash","-lc",shlex.quote(script)]
def host(runner,script,input_data=None,timeout=240,check=True):
 if runner["kind"]=="admin": return run(["bash","-lc",script],input_data,timeout,check)
 return run(_remote_runner_ssh_args(runner,script),input_data,timeout,check)
def command(runner,args,input_data=None,timeout=180,check=True):
 # Preserve argv boundaries when using the runner's existing Tailscale SSH transport.
 if isinstance(args,(str,bytes)):raise TypeError("command requires an argument list, not a shell string")
 script=" ".join(shlex.quote(str(part)) for part in args)
 return host(runner,script,input_data=input_data,timeout=timeout,check=check)
def host_popen(runner,script):
 args=["bash","-lc",script] if runner["kind"]=="admin" else _remote_runner_ssh_args(runner,script)
 return subprocess.Popen(args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,env=_subprocess_env())
def container_security_args(root_mode):
 # ROOT is a UID-0 Jupyter process inside gVisor, not a nested systemd host.
 # gVisor does not expose the writable cgroup controller systemd requires.
 args=["--cap-drop=ALL","--security-opt=no-new-privileges"]
 if root_mode:
  for cap in ("CHOWN","DAC_OVERRIDE","FOWNER","FSETID","KILL","SETGID","SETUID","NET_BIND_SERVICE","SYS_CHROOT","AUDIT_WRITE","SETFCAP"):
   args.extend(["--cap-add",cap])
 else:
  args.extend(["--cap-drop=ALL","--read-only"])
 return args
def private_host_args():
 # Isolated Docker bridge DNS does not resolve the private UMN zone. Pin the
 # required service names to the current Admin tailnet IP while retaining the
 # DNS hostname in HTTPS URLs for SNI and certificate hostname verification.
 if not ADMIN_IP:
  raise RuntimeError("UMN_ADMIN_TAILSCALE_IP is required for private NEXORA service mappings.")
 return ["--add-host",f"pypi.api.umn.internal:{ADMIN_IP}",
         "--add-host",f"signup.api.umn.internal:{ADMIN_IP}"]
def peers():
 try:
  d=json.loads(run(["tailscale","status","--json"],timeout=10).stdout)
  return {x.get("TailscaleIPs",[""])[0]:x for x in d.get("Peer",{}).values() if x.get("TailscaleIPs")}
 except Exception: return {}
def capacity(r,provisional=False):
 """Allocate a fixed 16 GiB cgroup ceiling and rank runners by real memory pressure."""
 probe=("import json,os; m={}; "
        "[m.__setitem__(p[0].rstrip(':'),int(p[1])) for p in "
        "(line.split() for line in open('/proc/meminfo')) if len(p)>=2 and p[0] in ('MemTotal:','MemAvailable:','SwapFree:','SwapTotal:')]; "
        "read=lambda p: open(p).read().strip() if os.path.isfile(p) else ''; "
        "lim=read('/sys/fs/cgroup/memory.max'); cur=read('/sys/fs/cgroup/memory.current'); "
        "lim1=read('/sys/fs/cgroup/memory/memory.limit_in_bytes'); cur1=read('/sys/fs/cgroup/memory/memory.usage_in_bytes'); "
        "limit=int(lim) if lim.isdigit() else (int(lim1) if lim1.isdigit() and int(lim1)<(1<<60) else 0); "
        "used=int(cur) if cur.isdigit() else (int(cur1) if cur1.isdigit() else 0); "
        "total=m.get('MemTotal',0); avail=m.get('MemAvailable',0); "
        "total=min(total,limit//1024) if limit else total; "
        "avail=min(avail,max(0,limit-used)//1024) if limit else avail; "
        "slim=read('/sys/fs/cgroup/memory.swap.max'); scur=read('/sys/fs/cgroup/memory.swap.current'); "
        "slim=int(slim) if slim.isdigit() else 0; scur=int(scur) if scur.isdigit() else 0; "
        "swapfree=m.get('SwapFree',0); swaptotal=m.get('SwapTotal',0); "
        "swapfree=min(swapfree,max(0,slim-scur)//1024) if slim else swapfree; "
        "cpu=read('/sys/fs/cgroup/cpu.max').split(); "
        "quota=(int(cpu[0])//int(cpu[1])) if len(cpu)==2 and cpu[0]!='max' and cpu[1].isdigit() and int(cpu[1])>0 else 0; "
        "q1=read('/sys/fs/cgroup/cpu/cpu.cfs_quota_us'); p1=read('/sys/fs/cgroup/cpu/cpu.cfs_period_us'); "
        "quota=quota or ((int(q1)//int(p1)) if q1.isdigit() and p1.isdigit() and int(p1)>0 else 0); "
        "cores=len(os.sched_getaffinity(0)) if hasattr(os,'sched_getaffinity') else (os.cpu_count() or 1); cores=min(cores,quota) if quota else cores; "
        "print(json.dumps({'cores':cores,'total_kib':total,'available_kib':avail,'swap_free_kib':swapfree,'swap_total_kib':swaptotal,'load1':float(open('/proc/loadavg').read().split()[0])}))")
 try:
  stats=None;last_probe_error="empty response"
  for attempt in range(3):
   result=host(r,"python3 -c "+shlex.quote(probe),timeout=90)
   raw=(result.stdout or b"").decode("utf-8","replace").strip()
   payload=next((line.strip() for line in reversed(raw.splitlines())
                 if line.strip().startswith("{") and line.strip().endswith("}")),"")
   if payload:
    try:
     stats=json.loads(payload)
     if not isinstance(stats,dict) or not all(k in stats for k in ("cores","total_kib","available_kib","load1")):
      raise ValueError("capacity JSON missing required fields")
     break
    except Exception as exc:last_probe_error=f"{type(exc).__name__}: {exc}"
   else:
    stderr=(result.stderr or b"").decode("utf-8","replace").strip()[-400:]
    last_probe_error=f"empty/non-JSON response; stdout={raw[-200:]!r}; stderr={stderr!r}"
   if attempt<2:time.sleep(attempt+1)
  if stats is None:raise RuntimeError("capacity probe returned no valid JSON after 3 attempts: "+last_probe_error)
  cores=max(1,int(stats["cores"]))
  total=int(stats["total_kib"])//1024;available=int(stats["available_kib"])//1024
  swap_free=int(stats.get("swap_free_kib",0))//1024
  swap_total=int(stats.get("swap_total_kib",0))//1024
  minimum_cores=PERSONAL_RUNNER_CPUS if r.get("kind")=="personal" else DEFAULT_CPUS
  if cores<minimum_cores:
   requirement=f"{minimum_cores:g} vCPU"
   r["capacity_error"]=f"runner exposes {cores} CPU cores; NEXORA requires at least {requirement}"
   return -1
  if available<HOST_RESERVE_MIB or total<HOST_RESERVE_MIB:
   r["capacity_error"]=f"runner cannot preserve the 2.5 GiB physical host reserve; MemAvailable={available} MiB"
   return -1
  # A first-time candidate may provision the standard 5 GiB swapfile before
  # the strict check. Afterwards, admission uses actual free swap, not estimates.
  backing_mib=5*1024 if provisional else swap_free
  safe_available_mib=(available-HOST_RESERVE_MIB)+backing_mib
  safe_total_mib=(total-HOST_RESERVE_MIB)+(5*1024 if provisional else swap_total)
  # Docker's 16 GiB limit is a ceiling, not a reservation. Allow sessions to
  # share/overcommit that ceiling; rank the least pressured runner using actual
  # available RAM, swap and CPU. The physical host reserve remains mandatory.
  r["total_cores"]=cores
  r["cpu_limit"]=PERSONAL_RUNNER_CPUS if r.get("kind")=="personal" else DEFAULT_CPUS
  r["memory_limit"]=f"{MIN_CONTAINER_MEMORY_GIB}g"
  r["available_memory_mib"]=available;r["swap_free_mib"]=swap_free;r["swap_total_mib"]=swap_total
  r["combined_available_mib"]=safe_available_mib;r["total_memory_mib"]=total
  cpu_free=max(0.0,cores-float(stats["load1"]))/cores
  return min(cpu_free,safe_available_mib/max(1,total+swap_total))
 except Exception as exc:
  r["capacity_error"]=f"capacity probe failed: {type(exc).__name__}: {exc}"
  return -1

def spawn_capacity_evidence(r,allocated_gib):
 """Stable, parseable memory evidence carried by the long-lived spawn event."""
 return (f"RAM alocată efectiv: {allocated_gib:.1f} GiB | "
         f"RAM disponibilă înainte de lansare: {int(r.get('available_memory_mib',0))} MiB | "
         f"swap liber înainte de lansare: {int(r.get('swap_free_mib',0))} MiB | "
         f"capacitate combinată după rezerva hostului: {int(r.get('combined_available_mib',0))} MiB")

def apply_user_resource_limits(r, username):
 """Apply audited per-account caps without ever exceeding the runner's fixed class ceiling."""
 result=dict(r)
 db_path=Path(os.environ.get("UMN_NEXORA_DB_PATH",ROOT/"runtime"/"umn-cloud-data"/"nexora"/"nexora.sqlite3"))
 row=None
 if db_path.is_file():
  try:
   with sqlite3.connect(str(db_path),timeout=10) as db:
    db.row_factory=sqlite3.Row
    columns={item[1] for item in db.execute("PRAGMA table_info(account_limits)")}
    if {"username","cpu_limit","memory_gib","workspace_limit_mib"}.issubset(columns):
     row=db.execute("SELECT cpu_limit,memory_gib,workspace_limit_mib FROM account_limits WHERE username=? COLLATE NOCASE",(str(username),)).fetchone()
  except sqlite3.Error:
   row=None
 runner_cpu=PERSONAL_RUNNER_CPUS if result.get("kind")=="personal" else DEFAULT_CPUS
 if row:
  try:requested_cpu=float(row["cpu_limit"])
  except (TypeError,ValueError):requested_cpu=runner_cpu
  try:requested_memory=max(2,min(MAX_CONTAINER_MEMORY_GIB,int(row["memory_gib"])))
  except (TypeError,ValueError):requested_memory=MAX_CONTAINER_MEMORY_GIB
  try:workspace_mib=max(256,min(10240,int(row["workspace_limit_mib"])))
  except (TypeError,ValueError):workspace_mib=10240
  result["cpu_limit"]=min(runner_cpu,max(0.5,requested_cpu))
  result["memory_limit"]=f"{requested_memory}g"
  result["workspace_limit"]=f"{workspace_mib}m"
 else:
  result["cpu_limit"]=runner_cpu
  result["memory_limit"]=f"{MAX_CONTAINER_MEMORY_GIB}g"
  result["workspace_limit"]=WORKSPACE_LIMIT
 return result



def _admin_source_github_token():
 """Return the short-lived, repository-scoped GitHub Actions token for this Admin run."""
 token=os.environ.get("UMN_GITHUB_SOURCE_TOKEN","").strip()
 if not token:
  raise RuntimeError("The Admin workflow did not provide its short-lived GitHub source token to NEXORA.")
 return token


def _personal_runner_github_token():
 """Mint a short-lived GitHub App token scoped only to Admin-Runners Actions."""
 app_id=str(os.environ.get("UMN_GH_APP_ID","")).strip()
 if not app_id.isdigit() or len(GH_KEY.encode())<64:
  raise RuntimeError("UMN GitHub App credentials are unavailable for Personal Runner dispatch.")
 try:
  import jwt,requests
 except ImportError as exc:
  raise RuntimeError("Personal Runner dispatch requires the configured PyJWT and requests runtime dependencies.") from exc
 now=int(time.time())
 app_jwt=jwt.encode({"iat":now-60,"exp":now+540,"iss":app_id},GH_KEY,algorithm="RS256")
 if isinstance(app_jwt,bytes):app_jwt=app_jwt.decode("ascii")
 headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+app_jwt,"X-GitHub-Api-Version":"2022-11-28"}
 repository="Iustin-dev2014/Admin-Runners"
 installation=requests.get(f"https://api.github.com/repos/{repository}/installation",headers=headers,timeout=20)
 if installation.status_code!=200:
  raise RuntimeError(f"UMN GitHub App is not installed on {repository} or installation lookup failed (HTTP {installation.status_code}).")
 response=requests.post(
  f"https://api.github.com/app/installations/{installation.json()['id']}/access_tokens",
  headers=headers,json={"repositories":["Admin-Runners"],"permissions":{"actions":"write","contents":"write"}},timeout=20)
 if response.status_code!=201:
  raise RuntimeError(f"UMN GitHub App cannot dispatch Personal Runner workflows (HTTP {response.status_code}); grant Actions write on Admin-Runners.")
 return response.json()["token"]


def _dispatch_personal_runner(require_avx512=False,avx512_retry_count=0):
 """Start a Personal Runner; optional AVX-512 admission and retry budget are Admin-controlled."""
 import requests
 if not ADMIN_IP:
  raise RuntimeError("Personal Runner dispatch requires the current Admin Tailscale IP.")
 retries=max(0,min(10,int(avx512_retry_count)))
 token=_personal_runner_github_token()
 request_id=secrets.token_hex(8)
 payload={"ref":"main","inputs":{
  "request_id":request_id,
  "admin_tailscale_ip":ADMIN_IP,
  "run_minutes":"340",
  "require_avx512":"true" if require_avx512 else "false",
  "avx512_retries_remaining":str(retries)}}
 response=requests.post(
  "https://api.github.com/repos/Iustin-dev2014/Admin-Runners/actions/workflows/umn-personal-runner.yml/dispatches",
  headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
   "X-GitHub-Api-Version":"2022-11-28"},
  json=payload,timeout=25)
 if response.status_code!=204:
  detail=(response.text or "")[:400]
  raise RuntimeError(f"GitHub rejected Personal Runner dispatch (HTTP {response.status_code}): {detail}")
 return token,request_id

def _personal_runner_run_status(token,request_id):
 import requests
 response=requests.get(
  "https://api.github.com/repos/Iustin-dev2014/Admin-Runners/actions/workflows/umn-personal-runner.yml/runs",
  headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
   "X-GitHub-Api-Version":"2022-11-28"},
  params={"per_page":30},timeout=20)
 if response.status_code!=200:
  raise RuntimeError(f"Could not inspect Personal Runner workflow status (HTTP {response.status_code}).")
 for item in response.json().get("workflow_runs",[]):
  title=str(item.get("display_title") or item.get("name") or "")
  if request_id in title:return item
 return None



def _personal_runner_auth_branch(request_id):
 return "umn-runner-auth-"+request_id


def _personal_runner_publish_authkey(token,request_id,run_id):
 """Consume the runner's public-key artifact and publish only its encrypted auth key."""
 import io,zipfile,requests
 from cryptography.hazmat.primitives import hashes,serialization
 from cryptography.hazmat.primitives.asymmetric import padding
 repository="Iustin-dev2014/Admin-Runners"
 headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
  "X-GitHub-Api-Version":"2022-11-28"}
 artifacts=requests.get(
  f"https://api.github.com/repos/{repository}/actions/runs/{int(run_id)}/artifacts",
  headers=headers,params={"per_page":100},timeout=20)
 if artifacts.status_code!=200:
  raise RuntimeError(f"Could not inspect Personal Runner public-key artifacts (HTTP {artifacts.status_code}).")
 expected="runner-public-key-"+request_id
 artifact=next((x for x in artifacts.json().get("artifacts",[])
  if x.get("name")==expected and not x.get("expired")
  and int((x.get("workflow_run") or {}).get("id") or run_id)==int(run_id)),None)
 if not artifact:return None
 archive=requests.get(
  f"https://api.github.com/repos/{repository}/actions/artifacts/{int(artifact['id'])}/zip",
  headers=headers,timeout=30)
 if archive.status_code!=200:
  raise RuntimeError(f"Could not download Personal Runner public-key artifact (HTTP {archive.status_code}).")
 try:
  with zipfile.ZipFile(io.BytesIO(archive.content)) as bundle:
   names=[n for n in bundle.namelist() if n.endswith("runner-public-key.json")]
   if len(names)!=1:raise ValueError("artifact must contain exactly one runner-public-key.json")
   public_data=json.loads(bundle.read(names[0]).decode("utf-8"))
 except Exception as exc:
  raise RuntimeError("Personal Runner public-key artifact is invalid or malformed.") from exc
 if public_data.get("request_id")!=request_id or int(public_data.get("workflow_run_id") or 0)!=int(run_id):
  raise RuntimeError("Personal Runner public-key artifact does not match the dispatched request and workflow run.")
 pem=str(public_data.get("public_key_pem") or "").encode("ascii")
 try:public_key=serialization.load_pem_public_key(pem)
 except Exception as exc:raise RuntimeError("Personal Runner supplied an invalid public encryption key.") from exc
 from server.umn_tailscale_auth import make_tailscale_authkey
 auth_key=make_tailscale_authkey("Personal Runner",target_tag="tag:umn-personal-runner")
 encrypted=public_key.encrypt(auth_key.encode("ascii"),padding.OAEP(
  mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
 auth_key=""
 response_payload={"request_id":request_id,"workflow_run_id":int(run_id),
  "ciphertext_b64":base64.b64encode(encrypted).decode("ascii")}
 branch=_personal_runner_auth_branch(request_id)
 main_ref=requests.get(f"https://api.github.com/repos/{repository}/git/ref/heads/main",
  headers=headers,timeout=20)
 if main_ref.status_code!=200:
  raise RuntimeError(f"Could not read Admin-Runners main ref for encrypted key delivery (HTTP {main_ref.status_code}).")
 created=requests.post(f"https://api.github.com/repos/{repository}/git/refs",
  headers=headers,json={"ref":"refs/heads/"+branch,"sha":main_ref.json()["object"]["sha"]},timeout=20)
 if created.status_code!=201:
  raise RuntimeError(f"Could not create one-use encrypted auth delivery ref (HTTP {created.status_code}).")
 body={"message":"Publish one-use encrypted UMN Personal Runner enrollment response",
  "content":base64.b64encode(json.dumps(response_payload,separators=(",",":")).encode()).decode(),
  "branch":branch}
 try:
  published=requests.put(f"https://api.github.com/repos/{repository}/contents/umn-runner-auth/"+request_id+".json",
   headers=headers,json=body,timeout=20)
 except Exception as exc:
  requests.delete(f"https://api.github.com/repos/{repository}/git/refs/heads/"+branch,
   headers=headers,timeout=15)
  raise RuntimeError("GitHub transport failed while publishing encrypted Personal Runner auth response.") from exc
 if published.status_code not in (200,201):
  requests.delete(f"https://api.github.com/repos/{repository}/git/refs/heads/"+branch,
   headers=headers,timeout=15)
  raise RuntimeError(f"Could not publish encrypted Personal Runner auth response (HTTP {published.status_code}).")
 return branch


def _personal_runner_cleanup_auth_branch(token,request_id):
 import requests
 repository="Iustin-dev2014/Admin-Runners"
 try:
  response=requests.delete(
   f"https://api.github.com/repos/{repository}/git/refs/heads/"+_personal_runner_auth_branch(request_id),
   headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
    "X-GitHub-Api-Version":"2022-11-28"},timeout=15)
  if response.status_code not in (204,404):
   logging.getLogger("umn-nexora").warning("Encrypted Personal Runner auth ref cleanup returned HTTP %s.",response.status_code)
 except Exception:
  logging.getLogger("umn-nexora").exception("Could not clean encrypted Personal Runner auth ref for %s.",request_id)


def _cancel_personal_runner(token,run_id):
 import requests
 try:
  requests.post(
   f"https://api.github.com/repos/Iustin-dev2014/Admin-Runners/actions/runs/{int(run_id)}/cancel",
   headers={"Accept":"application/vnd.github+json","Authorization":"Bearer "+token,
    "X-GitHub-Api-Version":"2022-11-28"},timeout=15)
 except Exception:
  logging.getLogger("umn-nexora").exception("Could not cancel expired Personal Runner workflow %s.",run_id)


def _personal_runner_peers():
 found=[]
 for ip,peer in peers().items():
  tags=set(peer.get("Tags") or [])
  if peer.get("Online") is True and "tag:umn-personal-runner" in tags:
   found.append({"id":ip,"kind":"personal","ip":ip,"hostname":str(peer.get("HostName") or "")})
 return found


def select_runner(exclude_ids=None,_wait_started=None,target="auto",status_callback=None,_force_new=False,require_avx512=False,avx512_retry_count=0,prewarm_vgpu_model=None):
 excluded=set(exclude_ids or ())
 if target not in {"auto","admin","minecraft","personal"}:
  raise ValueError("Unknown NEXORA runner target.")
 candidates=[]
 if target in {"auto","admin"} and ADMIN_IP:
  candidates.append({"id":"admin-node","kind":"admin","ip":ADMIN_IP})
 p=peers()
 if target in {"auto","minecraft"}:
  try:d=json.loads(REGISTRY.read_text())
  except Exception:d={}
  from datetime import datetime,timezone
  for iid,x in (d.get("instances") or {}).items():
   if not isinstance(x,dict) or str(x.get("repository","")).lower()!="iustin-dev2014/minecraft-hosting":continue
   if x.get("revoked") or x.get("resetted") or x.get("unregistered") or x.get("status") not in {"online","starting"}:continue
   ip=str(x.get("tailscale_ip",""))
   try:
    age=(datetime.now(timezone.utc)-datetime.fromisoformat(x["last_seen"].replace("Z","+00:00"))).total_seconds()
    if age>45 or ipaddress.ip_address(ip) not in ipaddress.ip_network("100.64.0.0/10") or p.get(ip,{}).get("Online") is not True:continue
   except Exception:continue
   candidates.append({"id":iid,"kind":"minecraft","ip":ip})
 if target=="personal":
  require_avx512=bool(require_avx512)
  # Only runners that passed the opt-in first-step AVX-512 admission carry
  # the verified hostname suffix. Legacy/unverified peers are never reused
  # for a request that explicitly requires AVX-512.
  candidates=[] if _force_new else [
   x for x in _personal_runner_peers()
   if str(x.get("id")) not in excluded
   and (not require_avx512 or str(x.get("hostname","")).endswith("-avx512"))
  ]
  if not candidates:
   if status_callback:status_callback("coadă Personal Runners","Nu există încă un Personal Runner online. Se pornește un workflow independent în Admin-Runners…",8)
   token,request_id=_dispatch_personal_runner(require_avx512=require_avx512,avx512_retry_count=avx512_retry_count)
   started=time.monotonic();deadline=started+3600;last_report=0;run_id=None;auth_branch=None
   while time.monotonic()<deadline:
    candidates=_personal_runner_peers()
    if require_avx512:
     candidates=[x for x in candidates if str(x.get("hostname","")).endswith("-avx512")]
    if candidates:
     if auth_branch:_personal_runner_cleanup_auth_branch(token,request_id)
     if status_callback:status_callback("runner Personal Runners conectat","Personal Runner conectat la Tailscale. Verific SSH, CPU, RAM și Docker înainte de alocare…",25)
     break
    run_state=None
    try:
     run_state=_personal_runner_run_status(token,request_id)
     if run_state:
      run_id=run_state.get("id") or run_id
      if run_id and auth_branch is None:
       auth_branch=_personal_runner_publish_authkey(token,request_id,run_id)
      if run_state.get("status")=="completed":
       raise RuntimeError("Personal Runner workflow completed before registering an online Tailnet peer; conclusion="+str(run_state.get("conclusion") or "unknown"))
    except RuntimeError:
     if auth_branch:_personal_runner_cleanup_auth_branch(token,request_id)
     if run_id:_cancel_personal_runner(token,run_id)
     raise
    except Exception as exc:
     logging.getLogger("umn-nexora").warning("Personal Runner status poll failed: %s",exc)
    elapsed=int(time.monotonic()-started)
    if status_callback and elapsed-last_report>=5:
     state=str((run_state or {}).get("status") or "queued")
     if state=="queued":
      message=f"Workflow #{request_id} este în coada GitHub Actions. Timp real de așteptare: {elapsed}s."
     else:
      message=f"Workflow #{request_id} rulează; se conectează la Tailscale și activează SSH. Timp real: {elapsed}s."
     status_callback("coadă Personal Runners",message,min(23,9+elapsed//45))
     last_report=elapsed
    time.sleep(5)
   if not candidates:
    if auth_branch:_personal_runner_cleanup_auth_branch(token,request_id)
    if run_id:_cancel_personal_runner(token,run_id)
    raise RuntimeError("Personal Runner nu a devenit online în 60 de minute. Workflow-ul a fost oprit dacă a putut fi identificat; verifică schimbul criptat de cheie și politica Tailscale pentru tag:umn-personal-runner.")
 ranked=[];failures=[]
 for runner in candidates:
  if runner["id"] in excluded:continue
  score=capacity(runner,provisional=True)
  if score>=0:ranked.append((score,runner))
  else:failures.append(f"{runner['id']}: {runner.get('capacity_error','not eligible')}")
 ranked.sort(key=lambda x:x[0],reverse=True)
 selected=None
 model=str(prewarm_vgpu_model or "").strip().lower()
 for _,runner in ranked:
  try:
   ensure_workspace_swap(runner)
   strict_score=capacity(runner)
  except Exception as exc:
   failures.append(f"{runner['id']}: swap backing failed: {type(exc).__name__}: {exc}")
   continue
  if strict_score<0:
   failures.append(f"{runner['id']}: {runner.get('capacity_error','insufficient RAM/swap backing after provisioning')}")
   continue
  if model=="mtx3060":
   if status_callback:status_callback("pregătire cache MTX 3060","Etapa 1/13 · Verificare cache-ul MTX 3060 pregătit de Admin Node și distribuire checksum-verificată către runner înainte de alocarea sesiunii…",10)
   try:
    ensure_vgpu_models(runner,model)
   except RunnerIneligibleError as exc:
    failures.append(f"{runner['id']}: MTX 3060 cache transfer capacity failed: {exc}")
    continue
   if status_callback:status_callback("cache MTX 3060 gata","Etapa 1/13 · RealVisXL, FastWan și engine-ul MTX 3060 sunt deja disponibile local pe runner; pasul de descărcare din spawn este eliminat.",13)
  selected=runner
  break
 if selected is not None:return selected
 detail="; ".join(failures) if failures else "no registered, online, authorized UMN runner was discovered"
 if target=="personal" and failures:
  raise RuntimeError("Personal Runner conectat, dar respins la verificarea de admitere: "+detail)
 label={"auto":"UMN","admin":"Admin Node","minecraft":"Minecraft Hosting","personal":"Personal Runners"}[target]
 raise RuntimeError(f"No online {label} runner can preserve the 2.5 GiB physical host reserve and provide the NEXORA runtime. "+detail)

def ensure_runtime(r):
 s=r"""
set -Eeuo pipefail
trap 'rc=$?; printf "[NEXORA_GVISOR] command failed: line=%s status=%s command=%s\\n" "$LINENO" "$rc" "$BASH_COMMAND" >&2; exit "$rc"' ERR
KEYRING="/usr/share/keyrings/gvisor-archive-keyring.gpg"
REPO_FILE="/etc/apt/sources.list.d/gvisor.list"
if ! command -v gpg >/dev/null 2>&1; then
 apt-get update -qq
 apt-get install -y --no-install-recommends gnupg
fi
mkdir -p /usr/share/keyrings
if [ ! -s "$KEYRING" ]; then
 curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o "$KEYRING"
 chmod 0644 "$KEYRING"
fi
echo "deb [arch=$(dpkg --print-architecture) signed-by=$KEYRING] https://storage.googleapis.com/gvisor/releases release main" > "$REPO_FILE"
INSTALLED_VERSION=""
RUNSC_DIR=""
if command -v runsc >/dev/null 2>&1; then
 INSTALLED_VERSION="$(runsc --version 2>/dev/null | head -n1 || true)"
 RUNSC_DIR="$(dirname "$(readlink -f "$(command -v runsc)")")"
fi
GVISOR_RECONFIGURE=0
if [ -z "$INSTALLED_VERSION" ] || [ ! -d "$RUNSC_DIR/gvisor-bin" ]; then
 OLD_RUNSC="$(command -v runsc || true)"
 if [ "$OLD_RUNSC" = "/usr/local/bin/runsc" ]; then rm -f "$OLD_RUNSC"; fi
 apt-get update -qq
 CANDIDATE="$(apt-cache policy runsc | awk '/Candidate:/ {candidate=$2} END {print candidate}')"
 if [ -z "$CANDIDATE" ] || [ "$CANDIDATE" = "(none)" ]; then
  echo "Signed gVisor repository has no installable runsc candidate for this runner architecture."
  apt-cache policy runsc || true
  exit 1
 fi
 echo "[NEXORA] Installing signed repository candidate runsc=$CANDIDATE."
 if dpkg-query -W -f='${Status}' runsc 2>/dev/null | grep -q 'install ok installed'; then
  apt-get install -y --no-install-recommends --reinstall runsc
 else
  apt-get install -y --no-install-recommends runsc
 fi
 GVISOR_RECONFIGURE=1
fi
RUNSC_DIR="$(dirname "$(readlink -f "$(command -v runsc)")")"
[ -d "$RUNSC_DIR/gvisor-bin" ] || { echo "Installed gVisor package is missing its gvisor-bin sidecar bundle."; exit 1; }
runsc --version | head -n1
if [ "$GVISOR_RECONFIGURE" = "1" ] || ! docker info --format '{{json .Runtimes}}' 2>/dev/null | grep -q '"runsc"'; then
 runsc install
 systemctl reload docker
fi
docker info --format '{{json .Runtimes}}' | grep -q '"runsc"'
# Keep runner preparation on the critical path minimal. Optional NUMA,
# compression and scheduler utilities are not required to launch NEXORA.
sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
sysctl -w vm.vfs_cache_pressure=50 >/dev/null 2>&1 || true
"""
 try:
  host(r,s,timeout=600)
 except Exception as exc:
  detail=str(exc).strip() or f"remote setup command failed without stdout/stderr ({type(exc).__name__})"
  raise RuntimeError(f"gVisor runtime setup failed on runner {r.get('id','unknown')}: {detail}") from exc
def ensure_workspace_swap(r):
 # Require 5 GiB of active host swap. Add a 32 MiB provisioning margin because
 # mkswap metadata and /proc/swaps accounting can make an exact-size file report
 # slightly less than its nominal size. Rebuild our own file if a prior attempt
 # left it active but just below the threshold.
 minimum_swap_gib=5
 minimum_swap_kib=minimum_swap_gib*1024*1024
 margin_kib=32*1024
 swapfile="/var/lib/umn-nexora-workspace.swap"
 s=f"""
set -Eeuo pipefail
MIN_SWAP_KIB=$(({minimum_swap_gib}*1024*1024))
MARGIN_KIB=$(({32}*1024))
SWAPFILE={shlex.quote(swapfile)}
if grep -Fq "$SWAPFILE" /proc/swaps; then
 if ! swapoff "$SWAPFILE"; then
  echo "Could not safely resize the existing NEXORA swapfile; swapoff failed."
  exit 1
 fi
fi
CURRENT_SWAP_KIB=$(awk -v path="$SWAPFILE" 'NR>1 && $1 != path {{ total += $3 }} END {{ print total+0 }}' /proc/swaps)
if [ "$CURRENT_SWAP_KIB" -lt "$MIN_SWAP_KIB" ]; then
 mkdir -p /var/lib
 REQUIRED_KIB=$((MIN_SWAP_KIB-CURRENT_SWAP_KIB+MARGIN_KIB))
 REQUIRED_BYTES=$((REQUIRED_KIB*1024))
 EXISTING_BYTES=0
 [ ! -f "$SWAPFILE" ] || EXISTING_BYTES=$(stat -c %s "$SWAPFILE")
 if [ "$EXISTING_BYTES" -lt "$REQUIRED_BYTES" ]; then
  AVAILABLE_KIB=$(df -Pk /var/lib | awk 'NR==2 {{ print $4 }}')
  if [ "$AVAILABLE_KIB" -lt "$((REQUIRED_KIB/1024+256))" ]; then
   echo "Insufficient disk space to provision the NEXORA swap backing with safety margin: need $((REQUIRED_KIB/1024)) MiB, available $AVAILABLE_KIB KiB."
   exit 1
  fi
  rm -f "$SWAPFILE"
  fallocate -l "$REQUIRED_BYTES" "$SWAPFILE" || dd if=/dev/zero of="$SWAPFILE" bs=1M count="$(( (REQUIRED_KIB+1023)/1024 ))" status=none
 fi
 chmod 600 "$SWAPFILE"
 mkswap "$SWAPFILE" >/dev/null
 if ! swapon "$SWAPFILE"; then
  echo "Could not activate the NEXORA swapfile. The runner kernel must permit swapon (CAP_SYS_ADMIN)."
  exit 1
 fi
fi
sysctl -w vm.swappiness=10 >/dev/null 2>&1 || true
ACTUAL_SWAP_KIB=$(awk 'NR>1 {{ total += $3 }} END {{ print total+0 }}' /proc/swaps)
[ "$ACTUAL_SWAP_KIB" -ge "$MIN_SWAP_KIB" ] || {{ echo "NEXORA swap backing is only $((ACTUAL_SWAP_KIB/1024)) MiB; 5120 MiB is required."; exit 1; }}
echo "NEXORA_SWAP_READY_MIB=$((ACTUAL_SWAP_KIB/1024))"
"""
 try:
  host(r,s,timeout=600)
 except Exception as exc:
  detail=str(exc).strip() or f"remote swap provisioning failed ({type(exc).__name__})"
  raise RuntimeError(f"Could not provision the required 5 GiB NEXORA swap backing on runner {r.get('id','unknown')}: {detail}") from exc
 r["workspace_swap_mode"]="provisioned-host-swap" if r.get("kind")=="personal" else "host-swap"

def container_memory_swap_limit(r,memory_limit):
 # Docker expects MemorySwap to be the combined RAM+swap ceiling. On Personal Runners, use the actual active host swap, capped at 5 GiB.
 memory_gib=int(str(memory_limit).lower().removesuffix("g"))
 host_swap_gib=min(5,max(0,int(r.get("swap_total_mib",0))//1024))
 return f"{memory_gib+host_swap_gib}g"
def ensure_image(r):
 image_ref=shlex.quote(IMAGE)
 # Use the current Admin workflow's short-lived repository-scoped token.
 # Send it over authenticated Tailscale SSH stdin, never in remote argv.
 source_token=_admin_source_github_token()
 s=f"""set -Eeuo pipefail
# Receive the short-lived GitHub Actions token via stdin; do not expose it in argv.
CACHE_HOME="${{HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}}"
if [ -z "$CACHE_HOME" ] || [ ! -d "$CACHE_HOME" ] || [ ! -w "$CACHE_HOME" ]; then
 CACHE_HOME="${{TMPDIR:-/tmp}}"
fi
CACHE_ROOT="$CACHE_HOME/.cache/umn-nexora"
mkdir -p "$CACHE_ROOT/contexts"
umask 077
AUTH_FILE=$(mktemp "$CACHE_ROOT/.github-auth.XXXXXX")
trap 'rm -f "$AUTH_FILE"' EXIT
if ! IFS= read -r GITHUB_TOKEN; then
 echo "Missing authenticated GitHub source token on NEXORA runner." >&2
 exit 1
fi
if [ -z "$GITHUB_TOKEN" ]; then
 echo "Empty authenticated GitHub source token on NEXORA runner." >&2
 exit 1
fi
printf 'Authorization: Bearer %s\\n' "$GITHUB_TOKEN" > "$AUTH_FILE"
unset GITHUB_TOKEN
COMMIT_META="$(curl -fsSL --retry 3 --retry-all-errors --connect-timeout 10 --max-time 45 -H "@$AUTH_FILE" -H 'Accept: application/vnd.github+json' https://api.github.com/repos/Iustin-dev2014/Admin/commits/main)"
SOURCE_SHA="$(printf '%s' "$COMMIT_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["sha"])')"
ROOT_TREE_SHA="$(printf '%s' "$COMMIT_META" | python3 -c 'import json,sys; print(json.load(sys.stdin)["commit"]["tree"]["sha"])')"
[[ "$SOURCE_SHA" =~ ^[0-9a-f]{{40}}$ && "$ROOT_TREE_SHA" =~ ^[0-9a-f]{{40}}$ ]] || {{ echo "Invalid NEXORA source commit/tree SHA."; exit 1; }}
ROOT_TREE="$(curl -fsSL --retry 3 --retry-all-errors --connect-timeout 10 --max-time 45 -H "@$AUTH_FILE" -H 'Accept: application/vnd.github+json' "https://api.github.com/repos/Iustin-dev2014/Admin/git/trees/$ROOT_TREE_SHA")"
TREE_PAIR="$(printf '%s' "$ROOT_TREE" | python3 -c 'import json,sys; e={{x["path"]:x for x in json.load(sys.stdin).get("tree",[])}}; required=("nexora","vgpu-driver"); assert all(k in e and e[k].get("type")=="tree" for k in required), "NEXORA image source trees are missing"; print(e["nexora"]["sha"]+":"+e["vgpu-driver"]["sha"])')"
CPU_BUILD_SIGNATURE="$(uname -m)-generic"
IMAGE_BUILD_SHA="$(printf '%s:%s' "$TREE_PAIR" "$CPU_BUILD_SIGNATURE" | sha256sum | awk '{{print $1}}')"
[[ "$IMAGE_BUILD_SHA" =~ ^[0-9a-f]{{64}}$ ]] || {{ echo "Invalid NEXORA image source fingerprint."; exit 1; }}
IMAGE_SOURCE_SHA=""
IMAGE_CPU_SIGNATURE=""
if docker image inspect {image_ref} >/dev/null 2>&1; then
 IMAGE_SOURCE_SHA="$(docker image inspect {image_ref} --format '{{{{ index .Config.Labels "umn.nexora.source-sha" }}}}' 2>/dev/null || true)"
 IMAGE_CPU_SIGNATURE="$(docker image inspect {image_ref} --format '{{{{ index .Config.Labels "umn.vgpu.cpu-build-signature" }}}}' 2>/dev/null || true)"
fi
if [ "$IMAGE_SOURCE_SHA" = "$IMAGE_BUILD_SHA" ] && [ "$IMAGE_CPU_SIGNATURE" = "$CPU_BUILD_SIGNATURE" ]; then
 echo "[NEXORA image cache] Reusing exact image-source-matched image {image_ref} ($IMAGE_BUILD_SHA)."
 exit 0
fi
if [ -n "$IMAGE_SOURCE_SHA" ]; then
 echo "[NEXORA image cache] Existing image is stale ($IMAGE_SOURCE_SHA); rebuilding for image sources $IMAGE_BUILD_SHA."
else
 echo "[NEXORA image cache] Existing image has no trusted source label; rebuilding for image sources $IMAGE_BUILD_SHA."
fi
CONTEXT="$CACHE_ROOT/contexts/$SOURCE_SHA"
if [ ! -s "$CONTEXT/.umn-source-sha" ] || ! grep -Fxq "$SOURCE_SHA" "$CONTEXT/.umn-source-sha"; then
 TMP="$CACHE_ROOT/.context-$SOURCE_SHA-$$"
 rm -rf "$TMP"
 mkdir -p "$TMP/root-control/src" "$TMP/python-sdk/nexora" "$TMP/vgpu-driver/vgpu_driver" "$TMP/vgpu-driver/vulkan-layer"
 API_BASE="https://api.github.com/repos/Iustin-dev2014/Admin/contents"
 download_one() {{
  local source="$1" destination="$2"
  mkdir -p "$TMP/$(dirname "$destination")"
  curl -fsSL --retry 3 --retry-all-errors --connect-timeout 10 --max-time 120 -H "@$AUTH_FILE" -H 'Accept: application/vnd.github.raw' "$API_BASE/$source?ref=$SOURCE_SHA" -o "$TMP/$destination"
  test -s "$TMP/$destination"
 }}
 FILES=(
  "nexora/Dockerfile|Dockerfile"
  "nexora/vgpu-command|vgpu-command"
  "vgpu-driver/pyproject.toml|vgpu-driver/pyproject.toml"
  "vgpu-driver/setup.py|vgpu-driver/setup.py"
  "vgpu-driver/vgpu_driver/_graphics_ext.c|vgpu-driver/vgpu_driver/_graphics_ext.c"
  "vgpu-driver/vulkan-layer/umn_vgpu_identity.c|vgpu-driver/vulkan-layer/umn_vgpu_identity.c"
  "vgpu-driver/vulkan-layer/VK_LAYER_UMN_vgpu_identity.json|vgpu-driver/vulkan-layer/VK_LAYER_UMN_vgpu_identity.json"
  "vgpu-driver/vulkan-layer/vgpu_vulkan_smoke.c|vgpu-driver/vulkan-layer/vgpu_vulkan_smoke.c"
  "vgpu-driver/vgpu_driver/__init__.py|vgpu-driver/vgpu_driver/__init__.py"
  "vgpu-driver/vgpu_driver/backend.py|vgpu-driver/vgpu_driver/backend.py"
  "vgpu-driver/vgpu_driver/protocol.py|vgpu-driver/vgpu_driver/protocol.py"
  "vgpu-driver/vgpu_driver/runtime.py|vgpu-driver/vgpu_driver/runtime.py"
  "vgpu-driver/vgpu_driver/graphics.py|vgpu-driver/vgpu_driver/graphics.py"
  "vgpu-driver/vgpu_driver/cli.py|vgpu-driver/vgpu_driver/cli.py"
  "vgpu-driver/vgpu_driver/tensor.py|vgpu-driver/vgpu_driver/tensor.py"
  "vgpu-driver/vgpu_driver/profiling.py|vgpu-driver/vgpu_driver/profiling.py"
  "vgpu-driver/vgpu_driver/image.py|vgpu-driver/vgpu_driver/image.py"
  "vgpu-driver/vgpu_driver/nn.py|vgpu-driver/vgpu_driver/nn.py"
  "vgpu-driver/vgpu_driver/device.py|vgpu-driver/vgpu_driver/device.py"
  "vgpu-driver/vgpu_driver/profiles.py|vgpu-driver/vgpu_driver/profiles.py"
  "vgpu-driver/vgpu_driver/generation.py|vgpu-driver/vgpu_driver/generation.py"
  "vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-txt2video.dgl|vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-txt2video.dgl"
  "vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-img2video.dgl|vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-img2video.dgl"
  "scripts/prepare-vgpu-generative-models.sh|scripts/prepare-vgpu-generative-models.sh"
  "vgpu-driver/build-sd-engine.sh|vgpu-driver/build-sd-engine.sh"
  "vgpu-driver/prepare-vgpu-generative-models.sh|vgpu-driver/prepare-vgpu-generative-models.sh"
  "vgpu-driver/vgpu_driver/llama_benchmark.py|vgpu-driver/vgpu_driver/llama_benchmark.py"
  "nexora/python-sdk/pyproject.toml|python-sdk/pyproject.toml"
  "nexora/python-sdk/nexora/__init__.py|python-sdk/nexora/__init__.py"
  "nexora/python-sdk/nexora/toolkit.py|python-sdk/nexora/toolkit.py"
  "nexora/python-sdk/nexora/cli.py|python-sdk/nexora/cli.py"
  "nexora/root-control/package.json|root-control/package.json"
  "nexora/root-control/.yarnrc.yml|root-control/.yarnrc.yml"
  "nexora/root-control/src/index.js|root-control/src/index.js"
  "nexora/root-control/nexora-entrypoint|root-control/nexora-entrypoint"
  "nexora/root-control/nexora-poweroff|root-control/nexora-poweroff"
 )
 pids=()
 for item in "${{FILES[@]}}"; do
  source="${{item%%|*}}"; destination="${{item#*|}}"
  download_one "$source" "$destination" &
  pids+=("$!")
  if [ "${{#pids[@]}}" -ge 8 ]; then
   for pid in "${{pids[@]}}"; do wait "$pid"; done
   pids=()
  fi
 done
 for pid in "${{pids[@]}}"; do wait "$pid"; done
 printf '%s\\n' "$SOURCE_SHA" > "$TMP/.umn-source-sha"
 rm -rf "$CONTEXT"
 mv "$TMP" "$CONTEXT"
 echo "[NEXORA source cache] Downloaded and atomically saved $(find "$CONTEXT" -type f | wc -l) source files for $SOURCE_SHA."
else
 echo "[NEXORA source cache] Reusing permanent source context for $SOURCE_SHA."
fi
for required in Dockerfile vgpu-command vgpu-driver/setup.py vgpu-driver/vgpu_driver/_graphics_ext.c root-control/package.json root-control/.yarnrc.yml root-control/src/index.js root-control/nexora-entrypoint root-control/nexora-poweroff python-sdk/pyproject.toml python-sdk/nexora/__init__.py python-sdk/nexora/toolkit.py python-sdk/nexora/cli.py vgpu-driver/pyproject.toml vgpu-driver/vgpu_driver/backend.py vgpu-driver/vgpu_driver/profiles.py vgpu-driver/vgpu_driver/generation.py vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-txt2video.dgl vgpu-driver/vgpu_driver/dgl_templates/wan2-2-ti2v-5b-fastwan-img2video.dgl vgpu-driver/build-sd-engine.sh vgpu-driver/prepare-vgpu-generative-models.sh scripts/prepare-vgpu-generative-models.sh vgpu-driver/vulkan-layer/umn_vgpu_identity.c vgpu-driver/vulkan-layer/VK_LAYER_UMN_vgpu_identity.json vgpu-driver/vulkan-layer/vgpu_vulkan_smoke.c; do
 test -s "$CONTEXT/$required" || {{ echo "NEXORA cached build context is incomplete: $required"; exit 1; }}
done
DOCKER_BUILDKIT=1 docker build --build-arg "UMN_VGPU_CPU_BUILD_SIGNATURE=$CPU_BUILD_SIGNATURE" --progress=plain --label "umn.nexora.source-sha=$IMAGE_BUILD_SHA" --label "umn.vgpu.cpu-build-signature=$CPU_BUILD_SIGNATURE" -t {image_ref} -f "$CONTEXT/Dockerfile" "$CONTEXT"
docker image inspect {image_ref} --format '{{{{ index .Config.Labels "umn.nexora.source-sha" }}}}' | grep -Fxq "$IMAGE_BUILD_SHA"
docker image inspect {image_ref} --format '{{{{ index .Config.Labels "umn.vgpu.cpu-build-signature" }}}}' | grep -Fxq "$CPU_BUILD_SIGNATURE"
"""
 # Prefer the exact image already built and verified on Admin. Only transfer when
 # the Personal Runner exposes the same CPU build signature; otherwise retain
 # the source-build fallback below to avoid shipping incompatible native code.
 admin_source_sha=""
 admin_cpu_signature=""
 if r.get("kind")=="personal":
  local_source=run(["docker","image","inspect",IMAGE,"--format","{{ index .Config.Labels \"umn.nexora.source-sha\" }}"],timeout=20,check=False)
  local_cpu=run(["docker","image","inspect",IMAGE,"--format","{{ index .Config.Labels \"umn.vgpu.cpu-build-signature\" }}"],timeout=20,check=False)
  if local_source.returncode==0 and local_cpu.returncode==0:
   admin_source_sha=local_source.stdout.decode("utf-8","replace").strip()
   admin_cpu_signature=local_cpu.stdout.decode("utf-8","replace").strip()
 s=s.replace('set -Eeuo pipefail', f'set -Eeuo pipefail\nADMIN_IMAGE_SOURCE_SHA={shlex.quote(admin_source_sha)}\nADMIN_IMAGE_CPU_SIGNATURE={shlex.quote(admin_cpu_signature)}',1)
 sentinel='if [ -n "$IMAGE_SOURCE_SHA" ]; then\n echo "[NEXORA image cache] Existing image is stale ($IMAGE_SOURCE_SHA); rebuilding for image sources $IMAGE_BUILD_SHA."'
 if sentinel not in s: raise RuntimeError("image stale branch not found")
 marker='if [ "$ADMIN_IMAGE_SOURCE_SHA" = "$IMAGE_BUILD_SHA" ] && [ "$ADMIN_IMAGE_CPU_SIGNATURE" = "$CPU_BUILD_SIGNATURE" ]; then\n echo "UMN_IMAGE_TRANSFER_REQUIRED"\n exit 42\nfi\n'
 s=s.replace(sentinel,marker+sentinel,1)
 result=host(r,s,input_data=(source_token+"\n").encode("utf-8"),timeout=3600,check=False)
 if result.returncode==42 and b"UMN_IMAGE_TRANSFER_REQUIRED" in (result.stdout or b""):
  save=subprocess.Popen(["docker","save",IMAGE],stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=_subprocess_env())
  compressor=subprocess.Popen(["gzip","-1"],stdin=save.stdout,stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=_subprocess_env())
  save.stdout.close()
  load=host_popen(r,"set -o pipefail; gzip -d | docker load")
  try:
   while True:
    chunk=compressor.stdout.read(1024*1024)
    if not chunk:break
    load.stdin.write(chunk)
   load.stdin.close()
   compressor.stdout.close()
   save_rc=save.wait(timeout=900)
   compress_rc=compressor.wait(timeout=900)
   load_rc=load.wait(timeout=900)
   save_err=(save.stderr.read() if save.stderr else b"").decode("utf-8","replace")[-1200:]
   compress_err=(compressor.stderr.read() if compressor.stderr else b"").decode("utf-8","replace")[-1200:]
   if save_rc or compress_rc or load_rc:
    raise RuntimeError(f"Verified Admin NEXORA image transfer failed (docker save={save_rc}, gzip={compress_rc}, remote docker load={load_rc}): {(save_err+' '+compress_err).strip()}")
  finally:
   for process in (save,compressor,load):
    if process.poll() is None:process.kill()
  verify=f'docker image inspect {image_ref} --format \'{{{{ index .Config.Labels "umn.nexora.source-sha" }}}}\' | grep -Fxq {shlex.quote(admin_source_sha)} && docker image inspect {image_ref} --format \'{{{{ index .Config.Labels "umn.vgpu.cpu-build-signature" }}}}\' | grep -Fxq {shlex.quote(admin_cpu_signature)}'
  host(r,verify,timeout=90)
  print(f"[NEXORA image transfer] Transferred source- and CPU-matched image from Admin to {r['id']} over Tailscale.")
 elif result.returncode:
  detail=(result.stderr or result.stdout or b"").decode("utf-8","replace")[-2500:]
  raise RuntimeError(f"NEXORA image preparation failed on {r['id']}: {detail}")
def vgpu_model_mount_args(model):
 if str(model or "").strip().lower()!="mtx3060":return []
 root=str(VGPU_MODEL_CACHE_ROOT)
 if not root.startswith("/") or "," in root:
  raise RuntimeError("UMN_NEXORA_VGPU_MODELS_CACHE must be an absolute path without commas.")
 return ["--mount",f"type=bind,source={root},target=/opt/umn-vgpu/models,readonly"]

def _vgpu_cache_verify_script(root):
 q=shlex.quote(root)
 return f"""set -euo pipefail
ROOT={q}
[ ! -L "$ROOT" ]
[ -x "$ROOT/engine/sd-cli" ]
[ -s "$ROOT/engine/libstable-diffusion.so" ]
[ -s "$ROOT/.umn-vgpu-engine.sha256" ]
[ -s "$ROOT/.umn-vgpu-models.sha256" ]
(cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256 && sha256sum -c .umn-vgpu-models.sha256)
"""


def _copy_vgpu_cache_to_runner(source_root,runner):
 root_q=shlex.quote(str(VGPU_MODEL_CACHE_ROOT))
 size_result=run(["du","-sk",str(source_root)],timeout=60)
 required_kib=int(size_result.stdout.decode("utf-8","replace").split()[0])+1048576
 remote=f"""set -euo pipefail
ROOT={root_q}
[ ! -L "$ROOT" ] || {{ echo "Refusing symlink vGPU cache root: $ROOT" >&2; exit 43; }}
mkdir -p "$(dirname "$ROOT")"
AVAILABLE_KIB="$(df -Pk "$(dirname "$ROOT")" | awk 'NR==2 {{print $4}}')"
if [ -z "$AVAILABLE_KIB" ] || [ "$AVAILABLE_KIB" -lt {required_kib} ]; then
 echo "Insufficient disk to receive the verified Admin Node model cache: need {required_kib} KiB including 1 GiB headroom; available $AVAILABLE_KIB KiB." >&2
 exit 42
fi
mkdir -p "$ROOT"
tar -C "$ROOT" -xf -
(cd "$ROOT" && sha256sum -c .umn-vgpu-engine.sha256 && sha256sum -c .umn-vgpu-models.sha256)
chmod 0755 "$ROOT" "$ROOT/image" "$ROOT/video" "$ROOT/engine"
chmod 0444 "$ROOT/.umn-vgpu-engine.sha256" "$ROOT/.umn-vgpu-models.sha256" "$ROOT/image/"* "$ROOT/video/"*
chmod 0555 "$ROOT/engine/sd-cli"
chmod 0444 "$ROOT/engine/libstable-diffusion.so"
"""
 source=subprocess.Popen(
  ["tar","-C",str(source_root),"-cf","-","image","video","engine",".umn-vgpu-engine.sha256",".umn-vgpu-models.sha256"],
  stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=_subprocess_env())
 try:
  destination=subprocess.Popen(_remote_runner_ssh_args(runner,remote),stdin=source.stdout,
   stdout=subprocess.PIPE,stderr=subprocess.PIPE,env=_subprocess_env())
  source.stdout.close()
  out,err=destination.communicate(timeout=4*60*60)
  source_err=source.communicate()[1]
  if destination.returncode==42:
   detail=(err or out or b"insufficient remote disk").decode("utf-8","replace")[-3000:]
   raise RunnerIneligibleError(f"Runner {runner['id']} cannot fit the verified Admin Node MTX 3060 cache: {detail}")
  if destination.returncode or source.returncode:
   detail=(err or source_err or out or b"cache transfer failed").decode("utf-8","replace")[-4000:]
   raise RuntimeError(f"Verified MTX 3060 cache transfer to {runner['id']} failed: {detail}")
 except subprocess.TimeoutExpired:
  destination.kill();source.kill()
  raise RuntimeError(f"MTX 3060 cache transfer to {runner['id']} exceeded the four-hour safety deadline.")


def ensure_vgpu_models(r,model):
 if str(model or "").strip().lower()!="mtx3060":return
 root=str(VGPU_MODEL_CACHE_ROOT)
 if not root.startswith("/") or "," in root:
  raise RuntimeError("UMN_NEXORA_VGPU_MODELS_CACHE must be an absolute path without commas.")
 admin={"id":"admin-node","kind":"admin","ip":ADMIN_IP}
 # All public model downloads and prebuilt-engine retrieval are Admin-Node
 # operations. The selected execution runner receives only a verified local
 # copy over the private tailnet; it never downloads model weights itself.
 verify=_vgpu_cache_verify_script(root)
 checked=host(admin,verify,timeout=120,check=False)
 if checked.returncode:
  helper=ROOT/"vgpu-driver"/"prepare-vgpu-generative-models.sh"
  if not helper.is_file():raise RuntimeError("Admin Node is missing the MTX 3060 model-cache provisioning helper.")
  prepare=f"""set -Eeuo pipefail
sudo -n env -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u http_proxy -u https_proxy -u all_proxy \\
 UMN_VGPU_MODELS_DIR={shlex.quote(root)} \\
 UMN_VGPU_DRIVER_ROOT={shlex.quote(str(ROOT/"vgpu-driver"))} \\
 UMN_VGPU_DOWNLOAD_MODELS=1 \\
 bash {shlex.quote(str(helper))}
"""
  result=host(admin,prepare,timeout=4*60*60,check=False)
  if result.returncode:
   detail=(result.stderr or result.stdout or b"Admin Node cache provisioning failed").decode("utf-8","replace")[-6000:]
   raise RuntimeError("Admin Node MTX 3060 model-cache preparation failed: "+detail)
  checked=host(admin,verify,timeout=120,check=False)
  if checked.returncode:
   detail=(checked.stderr or checked.stdout or b"checksum verification failed").decode("utf-8","replace")[-3000:]
   raise RuntimeError("Admin Node MTX 3060 cache failed final SHA-256 verification: "+detail)
 print("[NEXORA MTX 3060] Admin Node model and engine cache verified.")
 if r.get("kind")!="admin":
  remote_check=host(r,verify,timeout=90,check=False)
  if remote_check.returncode:
   print(f"[NEXORA MTX 3060] Streaming verified cache from Admin Node to runner {r['id']} over Tailscale.")
   _copy_vgpu_cache_to_runner(root,r)
   remote_check=host(r,verify,timeout=120,check=False)
   if remote_check.returncode:
    detail=(remote_check.stderr or remote_check.stdout or b"remote checksum verification failed").decode("utf-8","replace")[-3000:]
    raise RuntimeError(f"MTX 3060 cache on runner {r['id']} failed SHA-256 verification: {detail}")
  print(f"[NEXORA MTX 3060] Runner {r['id']} has a checksum-verified local cache copy.")

def network(r,user):
 digest=hashlib.sha256(user.encode()).hexdigest()
 name="nx-"+digest[:10]; bridge="brnx"+digest[:8]
 # A user can submit two spawn requests close together. Serialize the
 # inspect/create/inspect sequence on the runner so Docker's name check
 # cannot race and turn a harmless existing network into HTTP 500.
 s=f"""set -euo pipefail
mkdir -p /run/lock
exec 9>/run/lock/umn-nexora-network-{digest[:16]}.lock
flock -w 60 9
if ! docker network inspect {name} >/dev/null 2>&1; then
 docker network create --driver bridge --opt com.docker.network.bridge.name={bridge} --opt com.docker.network.bridge.enable_icc=false --label umn.nexora.managed=true --label umn.nexora.user-hash={digest[:16]} {name} >/dev/null || {{
  # Another process may have created the same network between inspect and
  # create. Re-inspect under the lock and reuse it only if it is valid.
  docker network inspect {name} >/dev/null 2>&1 || exit 1
 }}
fi
docker network inspect -f '{{{{.Driver}}}}|{{{{index .Options "com.docker.network.bridge.name"}}}}|{{{{index .Options "com.docker.network.bridge.enable_icc"}}}}|{{{{(index .IPAM.Config 0).Subnet}}}}' {name}"""
 raw=host(r,s,timeout=60).stdout.decode("utf-8","replace").strip()
 fields=raw.split("|")
 if len(fields)!=4:raise RuntimeError("NEXORA isolated network could not be inspected.")
 driver,actual_bridge,icc,subnet=fields
 if driver!="bridge" or actual_bridge!=bridge or icc.lower() not in {"false","0"}:
  raise RuntimeError("An existing Docker network uses the NEXORA network name but does not match the required isolated bridge configuration; it was preserved.")
 try:network_cidr=ipaddress.ip_network(subnet,strict=True)
 except ValueError as exc:raise RuntimeError("NEXORA isolated network returned an invalid subnet.") from exc
 ip=str(network_cidr.network_address+10)
 if ipaddress.ip_address(ip) not in network_cidr:
  raise RuntimeError("NEXORA isolated network subnet is too small for its dedicated container address.")
 return name,actual_bridge,str(network_cidr),ip
def firewall(r,user,bridge,subnet,ip,on=True,internet_enabled=True):
 tag=hashlib.sha256(user.encode()).hexdigest()[:8].upper(); chain="NX"+tag
 proxy_rule=f"iptables -A {chain} -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport {PROXY_PORT} -j ACCEPT\n" if internet_enabled else ""
 admin_proxy_rule=f"iptables -A {chain}I -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport {PROXY_PORT} -j ACCEPT\n" if internet_enabled else ""
 registry_rule=f"iptables -A {chain} -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 8083 -j ACCEPT\n"
 admin_registry_rule=f"iptables -A {chain}I -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 8083 -j ACCEPT\n"
 admin_enrollment_rule=f"iptables -A {chain}I -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 443 -j ACCEPT\n"
 enrollment_rule=f"iptables -A {chain} -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 443 -j ACCEPT\n"
 if on:
  s=f"""set -e
iptables -N {chain} 2>/dev/null || iptables -F {chain}
iptables -A {chain} -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A {chain} -i tailscale0 -s {ADMIN_IP} -d {ip} -p tcp --dport 8888 -j ACCEPT
iptables -A {chain} -i tailscale0 -s {ADMIN_IP} -d {ip} -p tcp --dport 8080 -j ACCEPT
host_bridge_ip=$(python3 -c "import ipaddress; print(ipaddress.ip_network('{subnet}').network_address+1)")
iptables -A {chain} -o {bridge} -s "$host_bridge_ip" -d {ip} -p tcp --dport 8080 -j ACCEPT
iptables -A {chain} -i lo -s 127.0.0.1 -d {ip} -p tcp --dport 8888 -j ACCEPT
{proxy_rule}{registry_rule}{enrollment_rule}# The single-user process calls HubAuth with Tornado, which does not consume
# HTTP(S)_PROXY. Permit only the private Tailscale Hub API listener as well.
iptables -A {chain} -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 8091 -j ACCEPT
iptables -A {chain} -j DROP
iptables -C DOCKER-USER -i {bridge} -j {chain} 2>/dev/null || iptables -I DOCKER-USER 1 -i {bridge} -j {chain}
iptables -C DOCKER-USER -o {bridge} -j {chain} 2>/dev/null || iptables -I DOCKER-USER 1 -o {bridge} -j {chain}"""
  if r["kind"]=="admin":
   s+=f"""
iptables -N {chain}I 2>/dev/null || iptables -F {chain}I
iptables -A {chain}I -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A {chain}I -i {bridge} -s {subnet} -d {ADMIN_IP} -p tcp --dport 8091 -j ACCEPT
{admin_proxy_rule}{admin_registry_rule}{admin_enrollment_rule}iptables -A {chain}I -j DROP
iptables -C INPUT -i {bridge} -j {chain}I 2>/dev/null || iptables -I INPUT 1 -i {bridge} -j {chain}I"""
 else:
  s=f"""set +e
iptables -D DOCKER-USER -i {bridge} -j {chain} 2>/dev/null
iptables -D DOCKER-USER -o {bridge} -j {chain} 2>/dev/null
iptables -F {chain} 2>/dev/null; iptables -X {chain} 2>/dev/null
iptables -D INPUT -i {bridge} -j {chain}I 2>/dev/null
iptables -F {chain}I 2>/dev/null; iptables -X {chain}I 2>/dev/null"""
 host(r,s,timeout=30,check=on)
def workspace_path(user):return NEXORA_ROOT/"workspaces"/safe(user,64)
def key(user):
 if len(GH_KEY.encode())<32:raise RuntimeError("UMN persistent encryption root is unavailable.")
 return hashlib.sha256(b"UMN-NEXORA-WORKSPACE-v1\0"+GH_KEY.encode()+b"\0"+user.encode()).digest()
def seal(user,data):
 n=secrets.token_bytes(12);return b"UMNNEXORA1"+n+AESGCM(key(user)).encrypt(n,data,user.encode())
def unseal(user,data):
 if not data.startswith(b"UMNNEXORA1"):raise RuntimeError("Invalid encrypted NEXORA workspace.")
 return AESGCM(key(user)).decrypt(data[10:22],data[22:],user.encode())
def _prune_versions(base,keep=20,max_bytes=50*1024*1024*1024):
 """Keep 20 recent encrypted versions and cap unpinned history at 50 GiB."""
 current=base.parent/(base.name+".json")
 current_generation=""
 if current.is_file() and not current.is_symlink():
  try:current_generation=str(json.loads(current.read_text()).get("generation") or "")
  except Exception:pass
 archived=[]
 for path in base.parent.glob(base.name+".*.json"):
  if path==current or path.is_symlink():continue
  try:
   manifest=json.loads(path.read_text());generation=str(manifest.get("generation") or "")
   if re.fullmatch(r"[0-9]+-[a-f0-9]+",generation):archived.append((int(generation.split("-",1)[0]),generation,path,manifest))
  except Exception:continue
 archived.sort(key=lambda x:x[0],reverse=True)
 keep_generations={x[1] for x in archived[:keep]}
 pinned=set()
 if current_generation:
  keep_generations.add(current_generation);pinned.add(current_generation)
 try:
  from server.umn_nexora_hub import connect
  with connect() as db:
   try:shared={str(x[0]) for x in db.execute("SELECT generation FROM nexora_shares WHERE owner=? COLLATE NOCASE AND revoked_at=0",(base.name,))}
   except Exception:shared=set()
   try:
    now=int(time.time())
    active_pins={str(x[0]) for x in db.execute("SELECT generation FROM nexora_version_pins WHERE username=? COLLATE NOCASE AND expires_at>?",(base.name,now))}
    db.execute("DELETE FROM nexora_version_pins WHERE username=? COLLATE NOCASE AND expires_at<=?",(base.name,now))
   except Exception:active_pins=set()
   keep_generations.update(shared);pinned.update(shared)
   keep_generations.update(active_pins);pinned.update(active_pins)
 except Exception:pass
 total_bytes=sum(int(x[3].get("size",0)) for x in archived if x[1] in keep_generations)
 for _,generation,path,manifest in reversed(archived):
  if total_bytes<=max_bytes:break
  if generation in pinned or generation not in keep_generations:continue
  keep_generations.discard(generation);total_bytes-=int(manifest.get("size",0))
 for _,generation,path,manifest in archived:
  if generation in keep_generations:continue
  for part in manifest.get("parts",[]):
   name=str(part.get("name") or "")
   if Path(name).name!=name or not name.startswith(base.name+"."+generation+".") or not name.endswith(".part"):continue
   target=base.parent/name
   try:
    if target.is_file() and not target.is_symlink():target.unlink()
   except OSError:pass
  try:path.unlink()
  except OSError:pass

def snapshot(r,c,user):
 base=workspace_path(user);base.parent.mkdir(parents=True,exist_ok=True)
 current_manifest=base.parent/(base.name+".json");previous_manifest=None
 if current_manifest.is_file():
  try:previous_manifest=json.loads(current_manifest.read_text())
  except Exception as exc:raise RuntimeError("Existing NEXORA checkpoint manifest is unreadable; refusing to replace it.") from exc
 generation=str(int(time.time()))+"-"+secrets.token_hex(4);parts=[];created=[]
 container=shlex.quote(c)
 # A normal live session is checkpointed with docker exec. The container
 # poweroff shim asks JupyterHub to stop this user's server, so the Hub
 # snapshots the live workspace before Docker removes the container.
 pipeline=f"set -o pipefail; if command -v pigz >/dev/null 2>&1; then (docker exec {container} tar -C /workspace --exclude=./NEXORA_WORKSPACE_RESTORE_WARNING.txt -cf - . | pigz -1 -n -p 2) || (docker cp {container}:/workspace/. - | pigz -1 -n -p 2); else (docker exec {container} tar -C /workspace --exclude=./NEXORA_WORKSPACE_RESTORE_WARNING.txt -cf - . | gzip -1 -n) || (docker cp {container}:/workspace/. - | gzip -1 -n); fi"
 script=f"timeout 300s bash -lc {shlex.quote(pipeline)}"
 proc=host_popen(r,script);total=0;buffer=bytearray();part_bytes=40*1024*1024;archive_digest=hashlib.sha256()
 def save_part(payload,index):
  nonce=secrets.token_bytes(12)
  encrypted=nonce+AESGCM(key(user)).encrypt(nonce,payload,user.encode())
  name=f"{base.name}.{generation}.{index:03d}.part"
  tmp=base.parent/(name+".tmp")
  tmp.write_bytes(encrypted);os.chmod(tmp,0o600);tmp.replace(base.parent/name)
  created.append(name)
  parts.append({"name":name,"size":len(payload),"sha256":hashlib.sha256(encrypted).hexdigest()})
 try:
  while True:
   chunk=proc.stdout.read(1024*1024)
   if not chunk:break
   total+=len(chunk);archive_digest.update(chunk)
   if total>MAX_ARCHIVE_BYTES:raise RuntimeError("Workspace checkpoint exceeds the 11 GiB encrypted archive safety limit.")
   buffer.extend(chunk)
   while len(buffer)>=part_bytes:
    save_part(bytes(buffer[:part_bytes]),len(parts));del buffer[:part_bytes]
  proc.stdout.close()
  code=proc.wait(timeout=240)
  if code:raise RuntimeError(f"Workspace tar checkpoint failed with exit code {code}.")
  if buffer:save_part(bytes(buffer),len(parts))
  if not parts:raise RuntimeError("Workspace checkpoint produced an empty archive.")
 except Exception:
  try:proc.kill()
  except Exception:pass
  try:proc.wait(timeout=10)
  except Exception:pass
  for name in created:
   try:(base.parent/name).unlink()
   except OSError:pass
  raise
 archive_hash=archive_digest.hexdigest()
 if previous_manifest and previous_manifest.get("archive_sha256")==archive_hash:
  for name in created:
   try:(base.parent/name).unlink()
   except OSError:pass
  _prune_versions(base,keep=20,max_bytes=50*1024*1024*1024)
  return True
 manifest={"version":2,"generation":generation,"parts":parts,"size":total,"archive_sha256":archive_hash}
 if current_manifest.is_file():
  try:
   previous=json.loads(current_manifest.read_text())
   previous_generation=str(previous.get("generation") or "")
   if previous_generation:
    archived=base.parent/(base.name+"."+previous_generation+".json")
    if not archived.exists():
     archived.write_text(json.dumps(previous));os.chmod(archived,0o600)
  except Exception:
   for name in created:
    try:(base.parent/name).unlink()
    except OSError:pass
   raise RuntimeError("Existing NEXORA checkpoint manifest is unreadable; refusing to replace it.")
 archived_current=base.parent/(base.name+"."+generation+".json")
 at=base.parent/(archived_current.name+".tmp");at.write_text(json.dumps(manifest));os.chmod(at,0o600);at.replace(archived_current)
 mt=base.parent/(base.name+".json.tmp");mt.write_text(json.dumps(manifest));os.chmod(mt,0o600);mt.replace(current_manifest)
 _prune_versions(base,keep=20,max_bytes=50*1024*1024*1024)
 return True
def restore(r,c,user,root_mode=False):
 base=workspace_path(user);mp=base.parent/(base.name+".json")
 if not mp.is_file():return
 manifest=json.loads(mp.read_text())
 if int(manifest.get("version",1))==2:
  tar_args=["docker","exec","-i",c,"tar","-C","/workspace","-xzf","-"]
  if root_mode:tar_args.append("--no-same-owner")
  script="timeout 300s "+" ".join(shlex.quote(x) for x in tar_args)
  proc=host_popen(r,script)
  try:
   restored=0
   for part in manifest["parts"]:
    encrypted=(base.parent/part["name"]).read_bytes()
    if hashlib.sha256(encrypted).hexdigest()!=part["sha256"]:raise RuntimeError("NEXORA encrypted workspace part failed integrity verification.")
    if len(encrypted)<28:raise RuntimeError("NEXORA encrypted workspace part is truncated.")
    plain=AESGCM(key(user)).decrypt(encrypted[:12],encrypted[12:],user.encode())
    if len(plain)!=int(part["size"]):raise RuntimeError("NEXORA workspace part has an invalid plaintext size.")
    restored+=len(plain);proc.stdin.write(plain)
   if restored!=int(manifest["size"]):raise RuntimeError("NEXORA workspace checkpoint size does not match its manifest.")
   proc.stdin.close()
   code=proc.wait(timeout=240)
   if code:raise RuntimeError(f"NEXORA workspace restore failed with exit code {code}.")
  except Exception:
   try:proc.kill()
   except Exception:pass
   try:proc.wait(timeout=10)
   except Exception:pass
   raise
  return
 # Backward compatibility for existing UMNNEXORA1 checkpoints.
 payload=b"".join((base.parent/n).read_bytes() for n in manifest["parts"])
 if len(payload)!=int(manifest["size"]) or hashlib.sha256(payload).hexdigest()!=manifest["sha256"]:raise RuntimeError("NEXORA workspace checkpoint failed integrity verification.")
 if len(payload)>MAX_ARCHIVE_BYTES:raise RuntimeError("NEXORA workspace snapshot is larger than allowed.")
 data=unseal(user,payload)
 if root_mode:tar_args=["tar","-C","/workspace","-xzf","-","--no-same-owner"]
 else:tar_args=["tar","-C","/workspace","-xzf","-"]
 if r["kind"]=="admin":run(["docker","exec","-i",c,*tar_args],data,240)
 else:host(r,"docker exec -i "+shlex.quote(c)+" "+" ".join(shlex.quote(x) for x in tar_args),data,240)
def discard_workspace_checkpoint(user):
 """Delete only this user's broken NEXORA checkpoint files; never follow symlinks."""
 base=workspace_path(user)
 prefix=base.name+"."
 removed=0
 try:
  entries=list(base.parent.iterdir())
 except FileNotFoundError:
  return 0
 except OSError:
  logging.getLogger("umn-nexora").exception("Could not inspect NEXORA checkpoint directory for %s",user)
  return 0
 for path in entries:
  name=path.name
  if name!=base.name+".json" and not (name.startswith(prefix) and name.endswith((".json",".part",".tmp"))):
   continue
  try:
   if path.is_file() or path.is_symlink():
    path.unlink()
    removed+=1
  except FileNotFoundError:
   pass
  except OSError:
   logging.getLogger("umn-nexora").exception("Could not remove broken workspace checkpoint file %s",path)
 return removed

def reset_container_workspace(r,c):
 """Empty the new isolated container's /workspace without touching any host path."""
 result=command(r,["docker","exec",c,"sh","-lc","find /workspace -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +"],timeout=60,check=False)
 if result.returncode:
  result=command(r,["docker","exec",c,"sh","-lc","rm -rf /workspace/* /workspace/.[!.]* /workspace/..?*; mkdir -p /workspace"],timeout=60,check=False)
 return result.returncode==0

def restore_or_reset(r,c,user,root_mode=False):
 """A broken checkpoint is a warning, never a reason to block a fresh server."""
 try:
  command(r,["docker","exec",c,"rm","-f","/workspace/NEXORA_WORKSPACE_RESTORE_WARNING.txt"],timeout=10,check=False)
  restore(r,c,user,root_mode=root_mode)
  command(r,["docker","exec",c,"rm","-f","/workspace/NEXORA_WORKSPACE_RESTORE_WARNING.txt"],timeout=10,check=False)
  return None
 except Exception as exc:
  logger=logging.getLogger("umn-nexora")
  logger.exception("Workspace restore failed for NEXORA user %s; starting with a clean workspace.",user)
  try:
   clean=reset_container_workspace(r,c)
  except Exception:
   clean=False
   logger.exception("Could not clear /workspace after failed restore for user %s.",user)
  try:
   removed=discard_workspace_checkpoint(user)
  except Exception:
   removed=0
   logger.exception("Could not purge broken checkpoint files for user %s.",user)
  if clean:
   message=("AVERTISMENT IMPORTANT — RESTAURAREA WORKSPACE-ULUI A EȘUAT. "
            "Fișierele din sesiunea veche NU au putut fi restaurate și este posibil ca backupul să fi fost corupt. "
            "Pentru a permite pornirea, workspace-ul acestei sesiuni a fost golit, iar checkpoint-urile vechi ale contului au fost eliminate. "
            "Serverul pornește cu un workspace nou, gol. Nu încărca și nu salva peste copii de rezervă externe până nu verifici situația. "
            f"Detaliu tehnic: {type(exc).__name__}: {str(exc)[:700]}")
  else:
   message=("AVERTISMENT CRITIC — RESTAURAREA WORKSPACE-ULUI A EȘUAT, iar curățarea automată a workspace-ului nu a putut fi confirmată. "
            "Serverul va porni totuși, dar fișierele prezente pot fi incomplete sau corupte. "
            "Nu suprascrie copii de rezervă externe; verifică manual workspace-ul. "
            f"Detaliu tehnic: {type(exc).__name__}: {str(exc)[:700]}")
   logger.critical("Could not verify clean /workspace after failed restore for user %s.",user)
  discard_count=removed
  warning_file=message
  try:
   marker=command(r,["docker","exec","-i",c,"sh","-lc","umask 022; cat > /workspace/NEXORA_WORKSPACE_RESTORE_WARNING.txt; chmod 0644 /workspace/NEXORA_WORKSPACE_RESTORE_WARNING.txt"],warning_file.encode("utf-8"),timeout=10,check=False)
   if marker.returncode:logger.error("Could not write the visible NEXORA restore warning marker for user %s.",user)
  except Exception:
   logger.exception("Could not write the visible NEXORA restore warning marker for user %s.",user)
  logger.warning("NEXORA restore recovery completed for %s: workspace_clean=%s, checkpoint_files_removed=%d",user,clean,discard_count)
  return message

def command(r,args,input_data=None,timeout=120,check=True):
 return host(r," ".join(shlex.quote(str(x)) for x in args),input_data,timeout,check)

def singleuser_environment(spawner):
 # Match the actual listener inside the isolated container, not the Hub-side
 # random-port sentinel used before Docker publishes the host port.
 env=spawner.get_env()
 if not ADMIN_IP:raise RuntimeError("UMN_ADMIN_TAILSCALE_IP is required for the private JupyterHub API.")
 env.update({"JUPYTERHUB_SERVICE_URL":"http://0.0.0.0:8888",
  # Use the private numeric Tailscale endpoint. Tornado's AsyncHTTPClient
  # does not honor HTTP_PROXY, and container DNS cannot resolve .umn.internal.
  "JUPYTERHUB_API_URL":f"http://{ADMIN_IP}:8091/hub/api","JUPYTERHUB_HOST":PUBLIC_URL,
  "HTTP_PROXY":f"http://{ADMIN_IP}:{PROXY_PORT}","HTTPS_PROXY":f"http://{ADMIN_IP}:{PROXY_PORT}",
  "http_proxy":f"http://{ADMIN_IP}:{PROXY_PORT}","https_proxy":f"http://{ADMIN_IP}:{PROXY_PORT}",
  "NO_PROXY":f"127.0.0.1,localhost,{ADMIN_IP},admin.umn.internal,nexora.umn.internal,pypi.api.umn.internal,signup.api.umn.internal",
  "no_proxy":f"127.0.0.1,localhost,{ADMIN_IP},admin.umn.internal,nexora.umn.internal,pypi.api.umn.internal,signup.api.umn.internal",
  "UMN_NEXORA_PYPI_URL":"http://pypi.api.umn.internal:8083/simple",
  "UMN_NEXORA_PUBLIC_PYPI_URL":"https://pypi.org/simple",
  # Make plain "pip install vgpu-driver" and other private UMN packages use
  # the authenticated-network private PEP 503 index by default. Keep PyPI as
  # an extra index for public dependencies; pypi.api is pinned by private_host_args.
  "PIP_INDEX_URL":"http://pypi.api.umn.internal:8083/simple",
  "PIP_EXTRA_INDEX_URL":"https://pypi.org/simple",
  "PIP_TRUSTED_HOST":"pypi.api.umn.internal",
  # Route SDK control, jobs and Pages API calls directly over the private
  # Tailscale Hub listener. This avoids public ingress/login HTML and keeps
  # bearer-token API responses on the same JSON-only Hub handlers.
  "NEXORA_CONTROL_API_URL":f"http://{ADMIN_IP}:8091/hub/nexora/api/control",
  "NEXORA_JOBS_API_URL":f"http://{ADMIN_IP}:8091/hub/nexora/api/jobs",
  "NEXORA_PAGES_API_URL":f"http://{ADMIN_IP}:8091/hub/nexora/api/pages",
  "UMN_ROOT_CA_B64":base64.b64encode(ROOT_CA_PATH.read_bytes()).decode() if ROOT_CA_PATH.is_file() else ""})
 # Accelerator selection is persistent per NEXORA identity and applied only
 # to the next container spawn. Missing schema defaults to CPU; a selected
 # VGPU instance is revalidated and any inconsistency aborts the spawn.
 try:
  from server.umn_nexora_hub import connect
  with connect() as db:
   row=db.execute("SELECT * FROM nexora_accelerator_settings WHERE username=? COLLATE NOCASE",
    (spawner.user.name,)).fetchone()
 except sqlite3.OperationalError as exc:
  if "no such table" not in str(exc).lower():raise RuntimeError("Could not read the NEXORA accelerator selection; refusing an unsafe fallback.") from exc
  row=None
 if not row or str(row["mode"])=="cpu":
  env["UMN_VGPU_MODE"]="cpu"
  if getattr(spawner,"log",None):
   spawner.log.info("NEXORA accelerator preference loaded user=%s mode=cpu row_present=%s",spawner.user.name,bool(row))
 elif str(row["mode"])=="vgpu":
  # NEXORA-native VGPU has no per-user VGPU account or online instance
  # requirement. Legacy instance records are consulted only to preserve the
  # previously selected virtual model; their account/identity is not used.
  model=str(row["accelerator_model"] if "accelerator_model" in row.keys() else "mtx2080").strip().lower()
  instance_id=str(row["instance_id"] or "")
  if instance_id:
   try:
    from server import umn_vgpu
    with umn_vgpu.db_connect() as vgpu_db:
     legacy=vgpu_db.execute("SELECT config FROM instances WHERE id=?",(instance_id,)).fetchone()
    if legacy:
     candidate=str(json.loads(legacy["config"] or "{}").get("accelerator_model",model)).strip().lower()
     if candidate in {"mtx2080","mtx3060"}:model=candidate
   except Exception:
    # Old VGPU account storage is optional and is never an admission dependency.
    pass
  if model not in {"mtx2080","mtx3060"}:raise RuntimeError("Selected NEXORA VGPU model is unsupported.")
  profile=str(row["profile"] or "balanced").strip().lower()
  if profile not in {"balanced","compute","ai","graphics","mixed"}:raise RuntimeError("Selected NEXORA VGPU profile is invalid.")
  threads=4 if spawner.runner.get("kind")=="personal" else 3
  purposes=["ai","scientific","python"] if model=="mtx2080" else ["ai","scientific","image","video","python"]
  if profile=="graphics":purposes=["graphics","python"] if model=="mtx2080" else ["graphics","image","video","python"]
  env["UMN_VGPU_MODE"]="vgpu"
  env["UMN_VGPU_MODEL"]=model
  env["UMN_VGPU_THREADS"]=str(threads)
  env["OMP_NUM_THREADS"]=str(threads)
  env["OPENBLAS_NUM_THREADS"]=str(threads)
  env["UMN_VGPU_PRECISION_POLICY"]="auto"
  env["UMN_VGPU_PRIORITY_POLICY"]="normal"
  env["UMN_VGPU_PURPOSES"]=",".join(purposes)
  env["UMN_VGPU_MODELS_DIR"]="/opt/umn-vgpu/models"
  env["UMN_VGPU_OUTPUT_DIR"]="/workspace/.umn-vgpu/generated"
  env["UMN_VGPU_INSTANCE_ID"]="nexora-native-"+safe(spawner.user.name,24)
  env["UMN_VGPU_PROFILE"]=profile
  if getattr(spawner,"log",None):
   spawner.log.info("NEXORA accelerator preference loaded user=%s mode=vgpu model=%s profile=%s database=%s",
    spawner.user.name,model,profile,str(__import__("server.umn_nexora_hub",fromlist=["NEXORA_DB"]).NEXORA_DB))
 else:
  raise RuntimeError("Unknown NEXORA accelerator mode; refusing to start.")
 return env

def _docker_object_missing(result):
 detail=(result.stderr or result.stdout).decode("utf-8","replace")
 return result.returncode!=0 and bool(re.search(r"no such (?:object|container)|no such container",detail,re.I))


def remove_managed_container(r,user,container_ref,logger=None):
 """Checkpoint, remove and verify one user's container before clearing Hub state."""
 probe=command(r,["docker","inspect","-f",'{{ index .Config.Labels "umn.nexora.user" }}',container_ref],timeout=20,check=False)
 if probe.returncode!=0:
  if _docker_object_missing(probe):return False
  detail=(probe.stderr or probe.stdout).decode("utf-8","replace")[-1200:]
  raise RuntimeError("Could not verify ownership of the NEXORA container before removal: "+detail)
 owner=probe.stdout.decode("utf-8","replace").strip()
 if owner!=user:
  raise RuntimeError("A container-name collision was detected: the existing container owner label does not match; it was preserved.")
 # Preserve the last container until its complete workspace has been
 # checkpointed successfully. If the container is stopped or unreadable,
 # fail closed instead of deleting its only remaining copy of user data.
 if not snapshot(r,container_ref,user):
  raise RuntimeError("Existing NEXORA container could not be checkpointed; it was preserved to prevent workspace data loss.")

 last_error=""
 for attempt in range(4):
  removed=command(r,["docker","rm","-f",container_ref],timeout=60,check=False)
  if removed.returncode:
   last_error=(removed.stderr or removed.stdout).decode("utf-8","replace")[-1200:]
  verify=command(r,["docker","inspect","-f","{{.Id}}",container_ref],timeout=20,check=False)
  if verify.returncode!=0:
   if _docker_object_missing(verify):
    if logger:logger.info("Checkpointed and verified removal of managed NEXORA container %s.",container_ref)
    return True
   detail=(verify.stderr or verify.stdout).decode("utf-8","replace")[-1200:]
   raise RuntimeError("Could not verify NEXORA container removal: "+detail)
  if attempt<3:time.sleep(0.5)
 raise RuntimeError("Docker still reports the NEXORA container after four forced-removal attempts; it was not cleared from Hub state. "+last_error)


def cleanup_user_resources(r,user,container_name,network_name=None,bridge=None,subnet=None,container_ip=None,logger=None):
 """Idempotently remove only this user's managed NEXORA runtime resources."""
 if not r:return
 if container_name:remove_managed_container(r,user,container_name,logger)
 if bridge and subnet and container_ip:
  try:firewall(r,user,bridge,subnet,container_ip,False)
  except Exception:
   if logger:logger.exception("NEXORA firewall cleanup failed.")
 if network_name:command(r,["docker","network","rm",network_name],timeout=30,check=False)

class UMNNexoraSpawner(Spawner):
 def options_form(self,spawner=None):
  # JupyterHub 5.3 calls the configured form as options_form(spawner).
  # Accept that explicit argument (and self for direct/backward-compatible calls)
  # so GET /hub/spawn cannot fail before the user's runner selector is rendered.
  personal='<option value="personal">Personal Runners · Gratuit</option>'
  return ("<fieldset style='max-width:680px;padding:18px;border:1px solid #456;border-radius:12px'>"
   "<legend><strong>Unde vrei să rulezi NEXORA?</strong></legend>"
   "<label for='runner_target'>Alege runnerul pentru această sesiune</label>"
   "<select id='runner_target' name='runner_target' onchange=\"document.getElementById('avx512-option').style.display=this.value==='personal'?'block':'none'\" style='display:block;width:100%;padding:12px;margin:10px 0;background:#102238;color:#fff;border:1px solid #456;border-radius:8px'>"
   "<option value='auto' selected>UMN Auto · selectare după capacitate</option>"
   "<option value='minecraft'>Minecraft Hosting Runner</option>"
   "<option value='admin'>Admin Node</option>"+personal+
   "</select><div id='avx512-option' style='display:none;margin-top:12px'>"
   "<label style='display:flex;align-items:flex-start;gap:9px;line-height:1.5'>"
   "<input type='checkbox' name='require_avx512' value='1' style='margin-top:3px'>"
   "<span><strong>Solicită CPU cu AVX-512</strong><br><small>Runner-ele fără AVX-512 vor fi oprite înainte de conectarea la UMN și înlocuite automat, în limita configurată de Admin Node.</small></span>"
   "</label></div><small>Alege mai întâi Personal Runners pentru a activa cerința AVX-512.</small></fieldset>")

 def options_from_form(self,formdata):
  raw=formdata.get("runner_target",["auto"])
  target=raw[0] if isinstance(raw,(list,tuple)) and raw else str(raw or "auto")
  target=str(target).strip().lower()
  if target not in {"auto","admin","minecraft","personal"}:raise ValueError("Selectează un runner NEXORA valid.")
  raw_avx=formdata.get("require_avx512",[])
  require_avx=bool(raw_avx) and str(raw_avx[0] if isinstance(raw_avx,(list,tuple)) else raw_avx).strip().lower() in {"1","true","on","yes"}
  if require_avx and target!="personal":raise ValueError("Cerința AVX-512 este disponibilă numai pentru Personal Runners.")
  return {"runner_target":target,"require_avx512":require_avx}

 def __init__(self,**kw):
  # Spawner.port is a Traitlets Integer trait. JupyterHub expects its
  # unallocated sentinel to be 0, never None (which breaks login itself).
  super().__init__(**kw);self.runner=None;self.container_id=None;self.container_name=None;self.network=None;self.bridge=None;self.subnet=None;self.container_ip=None;self.host=None;self.last_snapshot=0;self.cpu_hot_since=None;self.spawn_status=None;self.allocated_memory_bytes=0;self.spawn_complete=True;self.spawn_stage="idle";self.root_mode=False;self.spawn_progress=0;self.spawn_started_at=0;self.session_started_at=0;self.session_deadline=0;self.session_budget_seconds=300;self.internet_enabled=True
 def get_state(self):
  x=super().get_state();x.update({k:getattr(self,k) for k in ("runner","container_id","container_name","network","bridge","subnet","container_ip","host","port","last_snapshot","cpu_hot_since","spawn_status","allocated_memory_bytes","spawn_stage","root_mode","spawn_progress","session_started_at","session_deadline","session_budget_seconds","internet_enabled")});return x
 def load_state(self,x):
  state=dict(x or {})
  # Older NEXORA state snapshots stored port=None. Normalize those snapshots
  # before Traitlets sees them, and reject malformed/out-of-range values.
  if "port" in state:
   try:port=int(state["port"] or 0)
   except (TypeError,ValueError):port=0
   state["port"]=port if 0<=port<=65535 else 0
  super().load_state(state)
  for k in ("runner","container_id","container_name","network","bridge","subnet","container_ip","host","last_snapshot","cpu_hot_since","spawn_status","allocated_memory_bytes","root_mode","session_started_at","session_deadline","session_budget_seconds","internet_enabled"):
   if k in state:setattr(self,k,state[k])
  if "port" in state:self.port=state["port"]
 def clear_state(self):
  try:
   if getattr(self,"user",None):
    from server.umn_nexora_hub import connect
    with connect() as db:db.execute("DELETE FROM nexora_sessions WHERE username=? COLLATE NOCASE",(self.user.name,))
  except Exception:
   if getattr(self,"log",None):self.log.exception("Could not clear persisted NEXORA session timer.")
  super().clear_state()
  for k in ("runner","container_id","container_name","network","bridge","subnet","container_ip","host","cpu_hot_since"):setattr(self,k,None)
  self.port=0
  self.last_snapshot=0
  self.spawn_status=None;self.allocated_memory_bytes=0;self.spawn_complete=True;self.spawn_stage="idle";self.spawn_progress=0;self.spawn_started_at=0;self.session_started_at=0;self.session_deadline=0;self.session_budget_seconds=300;self.internet_enabled=True
 async def progress(self):
  last_status=None
  while True:
   status=self.spawn_status
   if status and status!=last_status:
    yield {
     "progress":max(1,min(100,int(self.spawn_progress or 1))),
     "message":status,
     "stage":str(self.spawn_stage or "unknown"),
     # The JupyterHub progress protocol does not add ready/failed fields
     # automatically. Expose them explicitly so clients can distinguish a
     # completed spawn from a progress stream that merely ended.
     "ready":bool(self.spawn_stage=="gata" and int(self.spawn_progress or 0)>=100),
     "failed":status.startswith("Pornirea NEXORA a eșuat în etapa"),
    }
    last_status=status
   if self.spawn_complete:return
   await asyncio.sleep(0.2)
 def _publish_stage(self,stage,message,progress):
  self.spawn_stage=stage
  self.spawn_status=message
  self.spawn_progress=progress
  # Progress is event-driven. Never sleep to make a stage look longer: the
  # UI should advance immediately when the underlying operation completes.
 async def start(self):
  self.spawn_complete=False
  self.spawn_started_at=time.monotonic()
  self.spawn_progress=1
  self.spawn_stage="inițializare"
  self.spawn_status="Inițializare sesiune NEXORA și verificare cerere…"
  try:return await asyncio.to_thread(self._start)
  except Exception as exc:
   stage=self.spawn_stage or "necunoscut"
   self.log.exception("NEXORA SPAWN FAILED user=%s stage=%s",self.user.name,stage)
   try:cleanup_user_resources(self.runner,self.user.name,self.container_name,self.network,self.bridge,self.subnet,self.container_ip,self.log)
   except Exception:self.log.exception("NEXORA failed-spawn resource cleanup encountered an error.")
   self.container_id=None;self.host=None;self.port=0
   self.spawn_status=f"Pornirea NEXORA a eșuat în etapa «{stage}»: {type(exc).__name__}: {str(exc)[:12000]}";self.spawn_progress=100
   # JupyterHub treats ordinary exceptions from Spawner.start as an
   # unhandled HTTP 500. A retryable HTTP 503 is rendered as the normal
   # spawn form/error page and keeps the user's retry path available.
   raise HTTPError(503, self.spawn_status) from exc
  finally:self.spawn_complete=True
 def _start(self):
  user=self.user.name
  # Stop and checkpoint any published One-Shot page before restoring the notebook workspace.
  from server.umn_nexora_pages_runtime import stop_user_pages
  stop_user_pages(user)
  self._publish_stage("selectare runner","Etapa 1/13 · Selectare/rezervare runner UMN: fiecare sesiune cere 16 GiB backing RAM/swap plus 2,5 GiB RAM fizică rezervată hostului…",5)
  previous=self.runner
  if previous:
   # Do not abandon a previous runner/container if its workspace checkpoint
   # cannot be verified. Stop the new spawn rather than orphan user data.
   cleanup_user_resources(previous,user,self.container_name or "umn-nexora-"+safe(user,28),self.network,self.bridge,self.subnet,self.container_ip,self.log)
  self.container_id=None;self.container_name="umn-nexora-"+safe(user,28)
  self.network=self.bridge=self.subnet=self.container_ip=None
  user_options=getattr(self,"user_options",{}) or {}
  target=str(user_options.get("runner_target","auto")).strip().lower()
  require_avx512=bool(user_options.get("require_avx512",False)) and target=="personal"
  preview_env=singleuser_environment(self)
  selected_vgpu_model=preview_env.get("UMN_VGPU_MODEL") if preview_env.get("UMN_VGPU_MODE")=="vgpu" else ""
  try:avx512_retry_count=max(0,min(10,int(os.environ.get("UMN_PERSONAL_RUNNER_AVX512_RETRY_COUNT","0") or 0)))
  except (TypeError,ValueError):avx512_retry_count=0
  self.runner=select_runner(target=target,status_callback=self._publish_stage,require_avx512=require_avx512,avx512_retry_count=avx512_retry_count,prewarm_vgpu_model=selected_vgpu_model);r=self.runner
  self._publish_stage("curățare runner","Etapa 2/13 · Runner selectat: "+r["id"]+". Curățare resurse NEXORA vechi și verificare checkpoint…",12)
  cleanup_user_resources(r,user,self.container_name,logger=self.log)
  self._publish_stage("verificare capacitate","Etapa 3/13 · Verificare backing combinat de 16 GiB RAM/swap și rezervă fizică de 2,5 GiB pentru host…",19)
  self.spawn_status=f"Runner selectat: {r['id']} ({ {'admin':'Admin Node','minecraft':'Minecraft Hosting','personal':'Personal Runners'}.get(r['kind'],r['kind']) }). RAM fizic liber: {r.get('available_memory_mib',0)} MiB; swap liber: {r.get('swap_free_mib',0)} MiB; capacitate combinată după rezerva hostului: {r.get('combined_available_mib',0)} MiB; limită planificată: {r.get('memory_limit',DEFAULT_MEMORY)}. Se pregătește runtime-ul…"
  self.log.info("NEXORA SPAWN selected runner=%s kind=%s planned_ram=%s physical_available_mib=%s swap_free_mib=%s combined_after_reserve_mib=%s",r["id"],r["kind"],r.get("memory_limit",DEFAULT_MEMORY),r.get("available_memory_mib","unknown"),r.get("swap_free_mib","unknown"),r.get("combined_available_mib","unknown"))
  excluded=set()
  while True:
   self._publish_stage("verificare runtime gVisor","Etapa 4/13 · Verificare runtime gVisor/runsc și disponibilitatea Docker…",26);ensure_runtime(r)
   self._publish_stage("pregătire imagine Docker","Etapa 5/13 · Verificare imagine NEXORA preîncărcată…",33);ensure_image(r)
   try:
    self._publish_stage("pregătire backing storage","Etapa 6/13 · Pregătire backing storage de 10 GiB pentru workspace…",40);ensure_workspace_swap(r)
   except Exception as exc:
    excluded.add(r["id"])
    self.spawn_status=f"Runnerul {r['id']} nu poate asigura 10 GiB de backing storage după pregătirea imaginii; se caută alt runner UMN…"
    self.log.warning("NEXORA SPAWN runner=%s cannot provide workspace swap backing: %s",r["id"],exc)
    self.spawn_stage="selectare runner alternativ"
    self.runner=select_runner(exclude_ids=excluded,target=target,require_avx512=require_avx512,avx512_retry_count=avx512_retry_count,prewarm_vgpu_model=selected_vgpu_model,status_callback=self._publish_stage);r=self.runner
    cleanup_user_resources(r,user,self.container_name,logger=self.log)
    continue
   if capacity(r)>=0:
    break
   excluded.add(r["id"])
   self.spawn_status=f"Runnerul {r['id']} nu mai poate păstra backing-ul combinat de 16 GiB și rezerva de 2,5 GiB RAM fizică pentru host după pregătire; se caută alt runner UMN…"
   self.log.warning("NEXORA SPAWN runner=%s became ineligible after image preparation: %s",r["id"],r.get("capacity_error"))
   self.spawn_stage="selectare runner alternativ"
   self.runner=select_runner(exclude_ids=excluded,target=target,require_avx512=require_avx512,avx512_retry_count=avx512_retry_count);r=self.runner
   cleanup_user_resources(r,user,self.container_name,logger=self.log)
  r=apply_user_resource_limits(r,user)
  self.runner=r
  self.spawn_status=f"Runner activ: {r['id']} ({ {'admin':'Admin Node','minecraft':'Minecraft Hosting','personal':'Personal Runners'}.get(r['kind'],r['kind']) }). CPU: {r.get('cpu_limit')} vCPU; RAM: {r.get('memory_limit',DEFAULT_MEMORY)}; workspace: {r.get('workspace_limit',WORKSPACE_LIMIT)}; RAM disponibilă: {r.get('available_memory_mib',0)} MiB; swap liber: {r.get('swap_free_mib',0)} MiB. Se pornește serverul…"
  self.log.info("NEXORA SPAWN per-account limits runner=%s user=%s cpu_limit=%s memory_limit=%s workspace_limit=%s",r["id"],user,r.get("cpu_limit"),r.get("memory_limit"),r.get("workspace_limit"))
  self.container_name="umn-nexora-"+safe(user,28)
  self._publish_stage("creare rețea izolată","Etapa 7/13 · Creare rețea Docker izolată și adresă privată dedicată…",54);self.network,self.bridge,self.subnet,self.container_ip=network(r,user)
  self._publish_stage("configurare firewall","Etapa 8/13 · Aplicare reguli firewall per utilizator…",61);firewall(r,user,self.bridge,self.subnet,self.container_ip,True,self.internet_enabled)
  bind="127.0.0.1" if r["kind"]=="admin" else r["ip"]
  env=singleuser_environment(self)
  from server.umn_nexora_features import issue_pages_token
  env["NEXORA_PAGES_TOKEN"]=issue_pages_token(user,bind)
  env["NEXORA_PAGES_API_URL"]=f"http://{ADMIN_IP}:8091/hub/nexora/api/pages"
  env["UMN_NEXORA_ROOT_MODE"]="1" if self.root_mode else "0"
  memory_limit=r.get("memory_limit",DEFAULT_MEMORY)
  memory_swap_limit=container_memory_swap_limit(r,memory_limit)
  args=["docker","run","-d","--name",self.container_name,"--label","umn.nexora.managed=true",
   "--label","umn.nexora.user="+user,"--runtime=runsc","--network",self.network,"--ip",self.container_ip,
   "--publish",f"{bind}::8888","--publish",f"{bind}::8080",
   *private_host_args(),"--cpus",str(r.get("cpu_limit",DEFAULT_CPUS)),"--memory",memory_limit,"--memory-swap",memory_swap_limit,"--pids-limit","256",
   *container_security_args(self.root_mode),
   "--user","0:0" if self.root_mode else "1000:1000",
   "--tmpfs",f"/workspace:rw,nosuid,nodev,size={r.get("workspace_limit",WORKSPACE_LIMIT)},uid={0 if self.root_mode else 1000},gid={0 if self.root_mode else 1000}",
   "--tmpfs",f"/home/nexora:rw,nosuid,nodev,size=1g,uid={0 if self.root_mode else 1000},gid={0 if self.root_mode else 1000}",
   "--tmpfs",f"/tmp:rw,nosuid,nodev,size=1g,uid={0 if self.root_mode else 1000},gid={0 if self.root_mode else 1000}",
   "--tmpfs",f"/run:rw,nosuid,nodev,size=64m,uid={0 if self.root_mode else 1000},gid={0 if self.root_mode else 1000}"]
  args.extend(vgpu_model_mount_args(env.get("UMN_VGPU_MODEL")))
  for k,v in env.items():
   if v is not None and isinstance(v,(str,int,float)):args.extend(["-e",f"{k}={v}"])
  if self.root_mode:
   # The image entrypoint launches JupyterLab directly with allow_root=True.
   # Do not start systemd: gVisor does not expose writable cgroups.
   args.extend([IMAGE])
  else:
   args.extend([IMAGE,"jupyterhub-singleuser","--ip=0.0.0.0","--port=8888","--ServerApp.allow_remote_access=True","--ServerApp.root_dir=/workspace"])
  self._publish_stage("creare container Docker","Etapa 9/13 · Creare container gVisor cu UID "+("0" if self.root_mode else "1000")+", limite CPU/RAM și workspace separat…",68);self.container_id=command(r,args,timeout=180).stdout.decode().strip()[:64]
  if not re.fullmatch(r"[a-f0-9]{12,64}",self.container_id):raise RuntimeError("Docker returned an invalid NEXORA container ID.")
  page_mapping=command(r,["docker","port",self.container_id,"8080/tcp"],timeout=20).stdout.decode().strip().splitlines()
  if not page_mapping or ":" not in page_mapping[0]:raise RuntimeError("Docker did not publish the NEXORA Pages HTTP port.")
  page_host,page_port_text=page_mapping[0].rsplit(":",1)
  from server.umn_nexora_features import set_pages_endpoint
  set_pages_endpoint(user,page_host,int(page_port_text))
  memory_raw=command(r,["docker","inspect","-f","{{.HostConfig.Memory}}",self.container_id],timeout=20).stdout.decode().strip()
  self.allocated_memory_bytes=int(memory_raw)
  allocated_gib=self.allocated_memory_bytes/(1024**3)
  self._publish_stage("verificare securitate și limite",f"Etapa 10/13 · Audit Docker: UID, gVisor, capabilități, filesystem, RAM, swap și CPU. RAM alocată efectiv: {allocated_gib:.1f} GiB | RAM disponibilă înainte de lansare: {r.get('available_memory_mib',0)} MiB.",75)
  if self.allocated_memory_bytes!=16*1024**3:raise RuntimeError(f"Docker applied {self.allocated_memory_bytes} bytes; NEXORA requires an exact 16 GiB memory limit.")
  host_config=json.loads(command(r,["docker","inspect","-f","{{json .HostConfig}}",self.container_id],timeout=20).stdout.decode())
  if int(host_config.get("MemorySwap") or 0)!=21*1024**3:raise RuntimeError(f"Docker applied MemorySwap={host_config.get('MemorySwap')}; NEXORA requires 16 GiB RAM plus 5 GiB swap backing.")
  actual_user=command(r,["docker","inspect","-f","{{.Config.User}}",self.container_id],timeout=20).stdout.decode().strip()
  expected_user="0:0" if self.root_mode else "1000:1000"
  if actual_user!=expected_user:raise RuntimeError(f"NEXORA container UID mismatch: expected {expected_user}, got {actual_user!r}.")
  if host_config.get("Runtime")!="runsc":raise RuntimeError(f"NEXORA container is not using gVisor runsc: {host_config.get('Runtime')!r}.")
  if host_config.get("Privileged") or host_config.get("Binds"):raise RuntimeError("NEXORA container must never be privileged or receive legacy -v bind mounts.")
  actual_mounts=json.loads(command(r,["docker","inspect","-f","{{json .Mounts}}",self.container_id],timeout=20).stdout.decode() or "[]") or []
  actual_binds=[{"Type":m.get("Type"),"Source":m.get("Source"),"Destination":m.get("Destination"),"RW":bool(m.get("RW"))} for m in actual_mounts if m.get("Type")=="bind"]
  expected_binds=[]
  if env.get("UMN_VGPU_MODEL")=="mtx3060":
   expected_binds=[{"Type":"bind","Source":str(VGPU_MODEL_CACHE_ROOT),"Destination":"/opt/umn-vgpu/models","RW":False}]
  if actual_binds!=expected_binds:raise RuntimeError(f"NEXORA container host bind-mount allowlist mismatch: {actual_binds!r}.")
  if any(m.get("Type") not in {"tmpfs","bind"} for m in actual_mounts):raise RuntimeError("NEXORA container received an unapproved non-tmpfs mount.")
  security_opts=host_config.get("SecurityOpt") or []
  if not any("no-new-privileges" in str(x).lower() for x in security_opts):raise RuntimeError("NEXORA container lost its no-new-privileges protection.")
  if bool(host_config.get("ReadonlyRootfs"))==bool(self.root_mode):raise RuntimeError("NEXORA root filesystem read-only policy does not match the selected user mode.")
  if "ALL" not in (host_config.get("CapDrop") or []):raise RuntimeError("NEXORA container did not drop all Linux capabilities before applying its allowlist.")
  actual_caps={str(x).removeprefix("CAP_") for x in (host_config.get("CapAdd") or [])}
  security_args=container_security_args(True)
  expected_caps={security_args[i+1] for i,x in enumerate(security_args[:-1]) if x=="--cap-add"}
  if actual_caps!=(expected_caps if self.root_mode else set()):raise RuntimeError(f"NEXORA container capability allowlist mismatch: {sorted(actual_caps)}.")
  if self.root_mode:
   pid1=command(r,["docker","exec",self.container_id,"ps","-p","1","-o","args="],timeout=20).stdout.decode().strip()
   if "jupyterhub-singleuser" not in pid1:raise RuntimeError(f"NEXORA ROOT container PID 1 must be the Jupyter single-user process; found {pid1!r}.")
  expected_swap_bytes=int(memory_swap_limit[:-1])*(1024**3)
  if int(host_config.get("MemorySwap") or 0)!=expected_swap_bytes:raise RuntimeError("Docker did not apply the requested NEXORA memory+swap cgroup limit.")
  expected_nano_cpus=int(float(r.get("cpu_limit",DEFAULT_CPUS))*1_000_000_000)
  if int(host_config.get("NanoCpus") or 0)!=expected_nano_cpus:raise RuntimeError("Docker did not apply the requested NEXORA vCPU quota.")
  tmpfs=host_config.get("Tmpfs") or {}
  workspace_spec=str(tmpfs.get("/workspace","")).lower()
  workspace_size=re.search(r"(?:^|,)size=([^,]+)",workspace_spec)
  expected_workspace_bytes=int(WORKSPACE_LIMIT[:-1])*(1024**3)
  if not workspace_size or workspace_size.group(1) not in {WORKSPACE_LIMIT.lower(),str(expected_workspace_bytes)}:raise RuntimeError("NEXORA workspace tmpfs does not have the configured storage ceiling.")
  allocated_gib=self.allocated_memory_bytes/(1024**3)
  runner_label={"admin":"Admin","minecraft":"Minecraft Hosting","personal":"Personal Runners"}.get(r["kind"],r["kind"])
  capacity_evidence=spawn_capacity_evidence(r,allocated_gib)
  self.spawn_status=f"Runner activ: {r['id']} ({runner_label}) | {capacity_evidence}."
  self.log.info("NEXORA SPAWN allocation confirmed user=%s runner=%s runner_kind=%s allocated_ram_bytes=%s allocated_ram_gib=%.2f available_before_launch_mib=%s",user,r["id"],r["kind"],self.allocated_memory_bytes,allocated_gib,r.get("available_memory_mib","unknown"))
  self._publish_stage("detectare port container","Etapa 11/13 · Container securizat. Detectare port 8888 și verificare PID 1…",82);p=command(r,["docker","port",self.container_id,"8888/tcp"],timeout=20).stdout.decode().strip().splitlines()[0]
  self.port=int(p.rsplit(":",1)[1]);self.host="127.0.0.1" if r["kind"]=="admin" else r["ip"]
  # Do not hand an unresponsive container to JupyterHub. Wait until the
  # single-user HTTP listener is actually accepting connections, and capture
  # Docker's original exit state/logs before cleanup can remove the container.
  self._publish_stage("așteptare pornire JupyterLab",f"Etapa 12/13 · Pornire JupyterLab și verificare TCP/HTTP reală pe portul 8888… | {capacity_evidence}",88)
  deadline=time.monotonic()+150
  last_probe=""
  while time.monotonic()<deadline:
   state=command(r,["docker","inspect","-f","{{json .State}}",self.container_id],timeout=15,check=False)
   state_detail=state.stdout.decode("utf-8","replace").strip()
   try:
    state_data=json.loads(state_detail)
    status=str(state_data.get("Status","unavailable"))
    exit_detail=(f"exit_code={state_data.get('ExitCode')} oom_killed={state_data.get('OOMKilled')} "
                 f"error={state_data.get('Error')!r} started_at={state_data.get('StartedAt')} "
                 f"finished_at={state_data.get('FinishedAt')}")
   except Exception:
    status=state_detail or "unavailable"
    exit_detail="docker_state_inspect_error="+(state.stderr or state.stdout).decode("utf-8","replace")[-2000:]
   if state.returncode or status!="running":
    logs=command(r,["docker","logs","--tail","220",self.container_id],timeout=20,check=False)
    detail=logs.stdout.decode("utf-8","replace")+"\\n"+logs.stderr.decode("utf-8","replace")
    raise RuntimeError("NEXORA container exited before JupyterLab became ready (docker state="+status+"; "+exit_detail+"). Complete container logs:\\n"+detail[-12000:])
   probe=command(r,["docker","exec",self.container_id,"python","-c",
    "import socket; s=socket.create_connection(('127.0.0.1',8888),timeout=2); s.close()"],timeout=8,check=False)
   if probe.returncode==0:break
   last_probe=(probe.stderr or probe.stdout).decode("utf-8","replace")[-1000:]
   time.sleep(2)
  else:
   logs=command(r,["docker","logs","--tail","220",self.container_id],timeout=20,check=False)
   detail=logs.stdout.decode("utf-8","replace")[-12000:]+"\n"+logs.stderr.decode("utf-8","replace")[-12000:]
   diagnostics=command(r,["docker","exec",self.container_id,"sh","-lc",
    "echo '=== PID 1 command ==='; ps -p 1 -o pid,ppid,stat,comm,args 2>&1 || true; "
    "echo '=== Jupyter single-user processes ==='; pgrep -af jupyterhub-singleuser 2>&1 || true; "
    "echo '=== required runtime files ==='; ls -ld /workspace /tmp/nexora 2>&1 || true; "
    "echo '=== process list ==='; ps -eo pid,ppid,stat,comm,args 2>&1 || true; "
    "echo '=== entrypoint ==='; sed -n '1,100p' /usr/local/bin/nexora-entrypoint 2>&1 || true"
    ],timeout=30,check=False)
   diag=diagnostics.stdout.decode("utf-8","replace")+"\n"+diagnostics.stderr.decode("utf-8","replace")
   raise RuntimeError("NEXORA single-user server did not open TCP port 8888 within 150 seconds. Last probe: "+last_probe+"\nContainer logs:\n"+detail[-12000:]+"\nROOT/Jupyter process diagnostics:\n"+diag[-18000:])
  # A listening TCP socket is not enough: verify the private Hub API path
  # and the single-user server token before publishing the session as ready.
  self._publish_stage("verificare autentificare Hub","Etapa 12/13 · Verificare HTTP și autentificare între JupyterLab și Hub-ul privat…",92)
  hub_probe_code = (
   "import json,os,sys,urllib.request,urllib.error\n"
   "base=os.environ.get('JUPYTERHUB_API_URL','').rstrip('/')\n"
   "token=os.environ.get('JUPYTERHUB_API_TOKEN','')\n"
   "expected=os.environ.get('JUPYTERHUB_USER','')\n"
   "if not base.endswith('/hub/api') or not token or not expected: raise SystemExit('Missing or invalid JupyterHub API environment.')\n"
   "req=urllib.request.Request(base+'/user',headers={'Authorization':'token '+token,'Accept':'application/json'})\n"
   "try:\n"
   " response=urllib.request.urlopen(req,timeout=10)\n"
   " payload=json.loads(response.read(65536))\n"
   " actual=str(payload.get('name') or '')\n"
   " print(json.dumps({'http_status':response.status,'hub_user_matches':actual.casefold()==expected.casefold(),'hub_user_present':bool(actual)}))\n"
   " sys.exit(0 if response.status==200 and actual.casefold()==expected.casefold() else 42)\n"
   "except urllib.error.HTTPError as error:\n"
   " print(json.dumps({'http_status':error.code,'error':'Hub rejected the single-user API token'}))\n"
   " sys.exit(43)\n"
   "except Exception as error:\n"
   " print(json.dumps({'error_type':type(error).__name__,'error':str(error)[:400]}))\n"
   " sys.exit(44)"
  )
  hub_probe=command(r,["docker","exec",self.container_id,"python","-c",hub_probe_code],timeout=20,check=False)
  hub_probe_output=(hub_probe.stdout or b"").decode("utf-8","replace").strip()
  if hub_probe.returncode!=0:
   detail=hub_probe_output or (hub_probe.stderr or b"").decode("utf-8","replace")[-1200:]
   raise RuntimeError("JupyterLab is listening but cannot authenticate to the private JupyterHub API. This is a direct cause of HTTP 500 after spawn. Hub API probe: "+detail[-1600:])
  try:hub_probe_result=json.loads(hub_probe_output.splitlines()[-1])
  except Exception as exc:raise RuntimeError("Private JupyterHub API probe returned invalid diagnostic JSON: "+hub_probe_output[-1200:]) from exc
  if hub_probe_result.get("hub_user_matches") is not True:
   raise RuntimeError("JupyterLab reached the Hub API, but the Hub authenticated a different user; refusing to publish this server as ready.")
  self._publish_stage("restaurare workspace","Etapa 13/13 · JupyterLab răspunde. Restaurare workspace criptat și verificare checkpoint…",95);restore_warning=restore_or_reset(r,self.container_id,user,root_mode=self.root_mode);self.last_snapshot=time.time()
  if not self.session_started_at:
   self.session_started_at=int(time.time());self.session_budget_seconds=300;self.session_deadline=self.session_started_at+300
  from server.umn_nexora_hub import connect
  with connect() as db:
   db.execute("INSERT INTO nexora_sessions(username,started_at,deadline,budget_seconds) VALUES(?,?,?,?) ON CONFLICT(username) DO UPDATE SET started_at=excluded.started_at,deadline=excluded.deadline,budget_seconds=excluded.budget_seconds",
    (user,self.session_started_at,self.session_deadline,self.session_budget_seconds))
  self.spawn_stage="gata";self.spawn_progress=100;self.spawn_status=f"NEXORA este gata: containerul, JupyterLab și securitatea au fost verificate. {capacity_evidence}." + ((" | "+restore_warning) if restore_warning else " Workspace-ul a fost restaurat cu succes sau nu exista un checkpoint.");self.log.info("NEXORA server for %s scheduled on %s; Docker-confirmed RAM allocation %.2f GiB; workspace_restore_warning=%s.",user,r["id"],allocated_gib,bool(restore_warning));return self.host,self.port
 async def poll(self):
  # The SQLite deadline is authoritative. Never let a stale in-memory deadline
  # expire a live container when the database is temporarily unavailable or a
  # session row has not yet been restored after a Hub restart.
  timer_authoritative=False
  try:
   from server.umn_nexora_hub import connect
   with connect() as db:timer=db.execute("SELECT started_at,deadline,budget_seconds FROM nexora_sessions WHERE username=? COLLATE NOCASE",(self.user.name,)).fetchone()
   if timer:
    self.session_started_at=int(timer["started_at"]);self.session_deadline=int(timer["deadline"]);self.session_budget_seconds=int(timer["budget_seconds"])
    timer_authoritative=True
   else:
    self.log.warning("NEXORA session timer row is missing for user=%s; refusing to stop a live container using stale in-memory timer state.",self.user.name)
  except Exception:
   self.log.exception("Could not refresh persisted NEXORA session timer; timer-based stop is suspended until SQLite is readable.")
  if timer_authoritative and self.session_deadline and time.time()>=self.session_deadline:
   # Expiry closes the whole NEXORA session, including any independently
   # executing background jobs owned by this user.
   try:
    from server.umn_nexora_features import TASKS
    from server.umn_nexora_hub import connect
    with connect() as db:
     ids=[x[0] for x in db.execute("SELECT id FROM jobs WHERE username=? AND state IN ('queued','running') AND mode='background'",(self.user.name,))]
     db.execute("UPDATE jobs SET state='cancelled' WHERE username=? AND state IN ('queued','running') AND mode='background'",(self.user.name,))
    for jid in ids:
     task=TASKS.get(jid)
     if task and not task.done():task.cancel()
   except Exception:self.log.exception("NEXORA could not cancel background jobs during session expiry.")
   self.log.info("NEXORA authoritative session timer expired user=%s deadline=%s budget_seconds=%s",self.user.name,self.session_deadline,self.session_budget_seconds)
   return 1
  return await asyncio.to_thread(self._poll,timer_authoritative)
 def _poll(self,timer_authoritative=True):
  if not self.runner or not self.container_id:return 1
  if timer_authoritative and self.session_deadline and time.time()>=self.session_deadline:
   self.log.info("NEXORA authoritative session timer expired; requesting complete container stop user=%s runner=%s deadline=%s budget_seconds=%s",self.user.name,self.runner.get("id"),self.session_deadline,self.session_budget_seconds)
   return 1
  x=command(self.runner,["docker","inspect","-f","{{.State.Running}}",self.container_id],timeout=15,check=False)
  probe_error=(x.stderr or x.stdout).decode("utf-8","replace").strip()
  if x.returncode:
   # Tailscale SSH / Docker transport failures do not prove the container stopped.
   # JupyterHub treats any non-None poll result as a dead server.
   if re.search(r"no such (?:object|container)|container.*not found",probe_error,re.I):
    self.log.warning("NEXORA container is confirmed missing on runner=%s user=%s: %s",self.runner.get("id"),self.user.name,probe_error[-1200:])
    return 1
   self.log.warning("NEXORA health probe inconclusive; preserving server user=%s runner=%s: %s",self.user.name,self.runner.get("id"),probe_error[-1200:])
   return None
  state=x.stdout.decode("utf-8","replace").strip().lower()
  if state=="false":
   detail=command(self.runner,["docker","inspect","-f","{{json .State}}",self.container_id],timeout=15,check=False)
   raw_state=detail.stdout.decode("utf-8","replace").strip()
   try:
    state_data=json.loads(raw_state)
    if not isinstance(state_data,dict):state_data={}
   except Exception: state_data={}
   logs=command(self.runner,["docker","logs","--tail","120",self.container_id],timeout=20,check=False)
   log_text=(logs.stdout or b"").decode("utf-8","replace")+(logs.stderr or b"").decode("utf-8","replace")
   self.log.error("NEXORA container exited unexpectedly user=%s runner=%s container=%s state=%s exit_code=%s oom_killed=%s error=%r started_at=%s finished_at=%s logs_tail=\\n%s",
    self.user.name,self.runner.get("id"),self.container_id,raw_state,state_data.get("ExitCode"),state_data.get("OOMKilled"),state_data.get("Error"),state_data.get("StartedAt"),state_data.get("FinishedAt"),log_text[-12000:])
   return 1
  if state!="true":
   self.log.warning("NEXORA health probe returned unknown state; preserving server user=%s runner=%s state=%r",self.user.name,self.runner.get("id"),state)
   return None
  now=time.time()
  if timer_authoritative and self.session_deadline and now>=self.session_deadline:
   self.log.info("NEXORA authoritative session timer expired; requesting complete container stop user=%s runner=%s deadline=%s",self.user.name,self.runner.get("id"),self.session_deadline)
   return 1
  if now-self.last_snapshot>=SNAPSHOT_SECONDS:
   try:
    if snapshot(self.runner,self.container_id,self.user.name):self.last_snapshot=now
   except Exception:self.log.exception("NEXORA autosave checkpoint failed; the running container remains active.")
  # Docker's --cpus cgroup is the CPU guard; useful active work must not be killed.
  # An explicit positive CPU_STOP_SECONDS value can opt back into the legacy guard.
  if CPU_STOP_SECONDS>0:
   x=command(self.runner,["docker","stats","--no-stream","--format","{{.CPUPerc}}",self.container_id],timeout=15,check=False)
   try:cpu=float(x.stdout.decode().strip().replace("%","")) if x.returncode==0 else 0
   except Exception:cpu=0
   if cpu>=99:
    self.cpu_hot_since=self.cpu_hot_since or now
    if now-self.cpu_hot_since>=CPU_STOP_SECONDS:
     self.log.error("Stopped NEXORA session for configured sustained CPU threshold.")
     self._stop();return 1
   else:self.cpu_hot_since=None
  else:self.cpu_hot_since=None
  return None
 async def stop(self,now=False):await asyncio.to_thread(self._stop)
 def _stop(self):
  if self.runner and self.container_id:
   # Never clear JupyterHub state until Docker confirms that the container
   # has been removed. A failed rm must not let root-mode restart reuse its name.
   remove_managed_container(self.runner,self.user.name,self.container_id,self.log)
   try:
    from server.umn_nexora_features import deactivate_pages
    deactivate_pages(self.user.name)
   except Exception:self.log.exception("NEXORA Pages route cleanup failed during session stop.")
   if self.network:
    command(self.runner,["docker","network","rm",self.network],timeout=30,check=False)
   try:firewall(self.runner,self.user.name,self.bridge,self.subnet,self.container_ip,False)
   except Exception:self.log.exception("NEXORA firewall cleanup failed.")
  self.clear_state()

async def run_oneshot(username,code):
 """Run a script in a fresh gVisor container and remove all of its state."""
 started=time.time()
 excluded=set()
 runner=None
 job="oneshot-"+secrets.token_hex(6)
 container_name="umn-nexora-"+job
 net=bridge=subnet=ip=None
 firewall_attempted=False
 try:
  while True:
   runner=await asyncio.to_thread(select_runner,excluded)
   await asyncio.to_thread(ensure_runtime,runner)
   await asyncio.to_thread(ensure_workspace_swap,runner)
   await asyncio.to_thread(ensure_image,runner)
   if await asyncio.to_thread(capacity,runner)>=0:break
   excluded.add(runner["id"])
  net,bridge,subnet,ip=await asyncio.to_thread(network,runner,job)
  firewall_attempted=True
  await asyncio.to_thread(firewall,runner,job,bridge,subnet,ip,True)
  ca=base64.b64encode(ROOT_CA_PATH.read_bytes()).decode() if ROOT_CA_PATH.is_file() else ""
  memory_limit=runner.get("memory_limit",DEFAULT_MEMORY)
  memory_swap_limit=container_memory_swap_limit(r,memory_limit)
  args=["docker","run","--rm","-i","--name",container_name,"--runtime=runsc","--network",net,"--ip",ip,
   "--cpus",str(runner.get("cpu_limit",DEFAULT_CPUS)),"--memory",memory_limit,"--memory-swap",memory_swap_limit,
   "--pids-limit","128","--cap-drop=ALL","--security-opt=no-new-privileges","--read-only",
   "--tmpfs",f"/workspace:rw,nosuid,nodev,size={WORKSPACE_LIMIT},uid=1000,gid=1000",
   "--tmpfs","/tmp:rw,nosuid,nodev,size=512m,uid=1000,gid=1000",
   *private_host_args(),
   "-e",f"HTTP_PROXY=http://{ADMIN_IP}:{PROXY_PORT}","-e",f"HTTPS_PROXY=http://{ADMIN_IP}:{PROXY_PORT}",
   "-e","UMN_NEXORA_PYPI_URL=http://pypi.api.umn.internal:8083/simple",
   "-e","UMN_NEXORA_PUBLIC_PYPI_URL=https://pypi.org/simple",
   "-e","NO_PROXY=pypi.api.umn.internal","-e","no_proxy=pypi.api.umn.internal",
   "-e",f"UMN_ROOT_CA_B64={ca}",IMAGE,"python","-c","import sys; exec(compile(sys.stdin.read(), '<nexora-oneshot>', 'exec'))"]
  result=await asyncio.to_thread(command,runner,args,code.encode(),660,False)
  return {"runner_id":runner["id"],"stdout":result.stdout.decode("utf-8","replace")[-200000:],
   "stderr":result.stderr.decode("utf-8","replace")[-200000:],"exit_code":result.returncode,
   "duration_ms":int((time.time()-started)*1000)}
 finally:
  if runner is not None:
   await asyncio.to_thread(command,runner,["docker","rm","-f",container_name],timeout=30,check=False)
   if net:
    await asyncio.to_thread(command,runner,["docker","network","rm",net],timeout=30,check=False)
   if firewall_attempted:
    await asyncio.to_thread(firewall,runner,job,bridge,subnet,ip,False)
