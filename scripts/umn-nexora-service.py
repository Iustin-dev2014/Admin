#!/usr/bin/env python3
"""Install and manage the UMN NEXORA Hub and its restricted egress proxy."""
from __future__ import annotations
import base64, hashlib, json, os, re, secrets, shlex, subprocess, sys, time, shutil, tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
DATA=Path(os.environ.get("UMN_NEXORA_DATA_DIR",ROOT/"runtime"/"umn-cloud-data"/"nexora"))
VENV=Path(os.environ.get("UMN_NEXORA_VENV","/opt/umn-nexora/venv"))
ENV_FILE=Path("/etc/umn-nexora.env")
UNIT=Path("/etc/systemd/system/umn-nexora.service")
SIGNUP_UNIT=Path("/etc/systemd/system/umn-nexora-signup.service")
ONBOARDING_UNIT=Path("/etc/systemd/system/umn-nexora-onboarding.service")
ONBOARDING_TIMER=Path("/etc/systemd/system/umn-nexora-onboarding.timer")
PROXY_PORT=int(os.environ.get("UMN_NEXORA_PROXY_PORT","3128"))
PYPI_PORT=int(os.environ.get("UMN_NEXORA_PYPI_PORT","8083"))
PYPI_UNIT=Path("/etc/systemd/system/umn-nexora-pypi.service")
ADMIN_IP=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()

def run(args,check=True,timeout=None):
 r=subprocess.run(args,text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=timeout)
 if check and r.returncode:raise RuntimeError(r.stdout[-5000:])
 return r

def install():
 if not ADMIN_IP:raise RuntimeError("UMN_ADMIN_TAILSCALE_IP is required before NEXORA can start.")
 DATA.mkdir(parents=True,exist_ok=True);(DATA/"workspaces").mkdir(exist_ok=True)
 os.chmod(DATA,0o700)
 def timed(label,action):
  started=time.monotonic()
  try:return action()
  finally:print(f"[NEXORA startup] {label}: {time.monotonic()-started:.1f}s",flush=True)

 def install_system_packages():
  required=("squid","python3-venv","python3-pip")
  missing=[]
  for package in required:
   check=run(["dpkg-query","-W","-f=${db:Status-Status}",package],check=False)
   if check.returncode or check.stdout.strip()!="installed":missing.append(package)
  # Hosted runners may provide Node/npm from the Actions tool cache rather
  # than Debian packages; test the actual executables before using apt.
  if not shutil.which("node"):missing.append("nodejs")
  if not shutil.which("npm"):missing.append("npm")
  if missing:
   print("[NEXORA startup] Missing OS packages: "+", ".join(missing),flush=True)
   apt_cache=Path(os.environ.get("UMN_NEXORA_APT_CACHE_DIR","/var/cache/apt/archives"))
   run(["sudo","install","-d","-m","0755",str(apt_cache),str(apt_cache/"partial")])
   # Reuse cached .deb archives across ephemeral Admin workflow runners.
   install_args=["sudo","apt-get","-o",f"Dir::Cache::archives={apt_cache}",
                 "-o","APT::Keep-Downloaded-Packages=true",
                 "install","-y","--no-install-recommends",*missing]
   attempt=run(install_args,check=False)
   if attempt.returncode:
    print("[NEXORA startup] Cached apt indexes could not satisfy dependencies; refreshing once.",flush=True)
    run(["sudo","apt-get","update"])
    run(install_args)
   cached_bytes=sum(p.stat().st_size for p in apt_cache.glob("*.deb") if p.is_file())
   print(f"[NEXORA startup] Reusable OS package archive size: {cached_bytes} bytes.",flush=True)
  else:print("[NEXORA startup] OS dependencies already installed; skipping apt update/install.",flush=True)

 timed("OS dependency check/install",install_system_packages)

 def install_proxy():
  check=run(["npm","list","--global","configurable-http-proxy@4.6.3","--depth=0"],check=False)
  if check.returncode:
   run(["sudo","npm","install","--global","--no-audit","--no-fund","configurable-http-proxy@4.6.3"])
  else:print("[NEXORA startup] configurable-http-proxy 4.6.3 already installed; skipping npm.",flush=True)
 timed("configurable-http-proxy",install_proxy)

 def install_python_runtime():
  run(["sudo","install","-d","-m","0755",str(VENV.parent)])
  check=run(["sudo",str(VENV/"bin"/"python"),"-c",
             "import jupyterhub, cryptography; assert jupyterhub.__version__ == '5.3.0'"],check=False)
  if check.returncode:
   run(["sudo","python3","-m","venv","--clear",str(VENV)])
   run(["sudo",str(VENV/"bin"/"python"),"-m","pip","install","--disable-pip-version-check",
        "jupyterhub==5.3.0","cryptography"])
  else:print("[NEXORA startup] Cached JupyterHub 5.3.0 environment is valid; skipping pip.",flush=True)
 timed("Python virtual environment",install_python_runtime)

 def publish_private_pypi():
  package_source=ROOT/"nexora"/"python-sdk"
  if not (package_source/"pyproject.toml").is_file():
   raise RuntimeError("The NEXORA SDK package source is missing from the Admin checkout.")
  # Build from a fresh writable copy. The checkout can contain stale or
  # read-only *.egg-info metadata (for example after cache restoration), and
  # setuptools calls os.utime() on that directory during egg_info.
  build_dir=Path(tempfile.mkdtemp(prefix="umn-nexora-pypi-build-"))
  packages=build_dir/"packages"
  build_source=build_dir/"source"
  packages.mkdir(parents=True,exist_ok=True)
  shutil.copytree(package_source,build_source,
                  ignore=shutil.ignore_patterns("*.egg-info","build","dist","__pycache__",".pytest_cache"))
  for current,dirs,files in os.walk(build_source):
   os.chmod(current,0o755)
   for filename in files:
    target=Path(current)/filename
    if not target.is_symlink():os.chmod(target,0o644)
  run([str(VENV/"bin"/"python"),"-m","pip","wheel","--disable-pip-version-check",
       "--no-deps","--wheel-dir",str(packages),str(build_source)],timeout=240)
  wheels=sorted(packages.glob("nexora-*.whl"),key=lambda p:p.stat().st_mtime,reverse=True)
  if not wheels:raise RuntimeError("Building the private NEXORA wheel produced no nexora-*.whl file.")
  wheel=wheels[0]
  digest=hashlib.sha256(wheel.read_bytes()).hexdigest()
  page=build_dir/"index.html"
  page.write_text('<!doctype html><html><body><a href="/packages/'+wheel.name+'#sha256='+digest+'">'+wheel.name+'</a></body></html>\n',encoding="utf-8")
  root_page=build_dir/"root-index.html"
  root_page.write_text('<!doctype html><html><body><a href="/simple/nexora/">nexora</a></body></html>\n',encoding="utf-8")
  run(["sudo","install","-d","-m","0755","/var/lib/umn-pypi/packages","/var/lib/umn-pypi/simple/nexora","/var/lib/umn-pypi/simple"])
  run(["sudo","install","-m","0644",str(wheel),"/var/lib/umn-pypi/packages/"+wheel.name])
  run(["sudo","install","-m","0644",str(page),"/var/lib/umn-pypi/simple/nexora/index.html"])
  run(["sudo","install","-m","0644",str(root_page),"/var/lib/umn-pypi/simple/index.html"])
  print("[NEXORA PyPI] Published "+wheel.name+" to the private PEP 503 index.",flush=True)

 timed("private NEXORA PyPI wheel/index",publish_private_pypi)

 def publish_private_vgpu_driver():
  project=ROOT/"vgpu-driver"
  if not (project/"pyproject.toml").is_file():raise RuntimeError("UMN VGPU driver package source is missing.")
  stage=Path(tempfile.mkdtemp(prefix="umn-vgpu-pypi-build-"));source=stage/"source";dist=stage/"dist";dist.mkdir()
  shutil.copytree(project,source,ignore=shutil.ignore_patterns("*.egg-info","build","dist","__pycache__"))
  run([str(VENV/"bin"/"python"),"-m","pip","wheel","--disable-pip-version-check","--no-deps","--wheel-dir",str(dist),str(source)],timeout=240)
  wheels=sorted(dist.glob("vgpu_driver-*.whl"))
  if len(wheels)!=1:raise RuntimeError("Expected exactly one vGPU-driver wheel.")
  wheel=wheels[0];digest=hashlib.sha256(wheel.read_bytes()).hexdigest()
  page=stage/"vgpu-index.html";page.write_text('<!doctype html><html><body><a href="/packages/'+wheel.name+'#sha256='+digest+'">'+wheel.name+'</a></body></html>\\n',encoding="utf-8")
  root_page=stage/"root-index.html";root_page.write_text('<!doctype html><html><body><a href="/simple/nexora/">nexora</a><a href="/simple/vgpu-driver/">vgpu-driver</a></body></html>\\n',encoding="utf-8")
  run(["sudo","install","-d","-m","0755","/var/lib/umn-pypi/packages","/var/lib/umn-pypi/simple/vgpu-driver"])
  run(["sudo","install","-m","0644",str(wheel),"/var/lib/umn-pypi/packages/"+wheel.name])
  run(["sudo","install","-m","0644",str(page),"/var/lib/umn-pypi/simple/vgpu-driver/index.html"])
  run(["sudo","install","-m","0644",str(root_page),"/var/lib/umn-pypi/simple/index.html"])
  print("[UMN VGPU PyPI] Published "+wheel.name+" to the private Tailscale-only index.",flush=True)
 timed("private UMN VGPU driver wheel/index",publish_private_vgpu_driver)

 def configure_private_pypi_service():
  # systemd runs the HTTP server as www-data, but GitHub Actions' workspace
  # lives below /home/runner, which is intentionally not traversable by
  # unprivileged services. Install a root-owned, read-only copy in /usr/local.
  server_dir=Path("/usr/local/lib/umn-nexora-pypi")
  run(["sudo","install","-d","-o","root","-g","root","-m","0755",str(server_dir)])
  run(["sudo","install","-o","root","-g","root","-m","0644",
       str(ROOT/"scripts"/"umn-nexora-pypi-server.py"),
       str(server_dir/"server.py")])
  unit=f"""[Unit]
Description=UMN private NEXORA PEP 503 package index
After=network-online.target tailscaled.service
Wants=network-online.target tailscaled.service
[Service]
Type=simple
User=www-data
Group=www-data
ExecStart=/usr/bin/python3 /usr/local/lib/umn-nexora-pypi/server.py --bind {ADMIN_IP} --port {PYPI_PORT} --directory /var/lib/umn-pypi
Restart=on-failure
RestartSec=2
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadOnlyPaths=/var/lib/umn-pypi
[Install]
WantedBy=multi-user.target
"""
  tmp=Path("/tmp/umn-nexora-pypi.service");tmp.write_text(unit)
  run(["sudo","install","-m","0644",str(tmp),str(PYPI_UNIT)]);tmp.unlink(missing_ok=True)
  # Only authenticated tailnet peers and this runner's own containers can
  # reach the private index; no public-interface listener is created.
  rule=["-i","tailscale0","-s","100.64.0.0/10","-d",ADMIN_IP,"-p","tcp","--dport",str(PYPI_PORT),"-j","ACCEPT"]
  check=run(["sudo","iptables","-C","INPUT",*rule],check=False)
  if check.returncode:run(["sudo","iptables","-I","INPUT","1",*rule])
  run(["sudo","systemctl","daemon-reload"])
  run(["sudo","systemctl","enable","--now","umn-nexora-pypi.service"])
  ready=False
  for attempt in range(20):
   probe=run(["curl","--noproxy","*","--fail","--silent","--show-error","--max-time","2",f"http://{ADMIN_IP}:{PYPI_PORT}/health"],check=False)
   if probe.returncode==0 and probe.stdout.strip()=="ok":ready=True;break
   time.sleep(1)
  if not ready:
   journal=run(["sudo","journalctl","-u","umn-nexora-pypi.service","--no-pager","-n","80"],check=False)
   raise RuntimeError("Private NEXORA PyPI HTTP readiness failed:\\n"+journal.stdout[-6000:])
  index=run(["curl","--noproxy","*","--fail","--silent","--show-error","--max-time","5",f"http://{ADMIN_IP}:{PYPI_PORT}/simple/nexora/"])
  if "nexora-" not in index.stdout:raise RuntimeError("Private NEXORA PEP 503 project page did not expose the built wheel.")
  print(f"[NEXORA PyPI] Private Tailscale-only HTTP index passed health and project-page checks on port {PYPI_PORT}.",flush=True)
 timed("private NEXORA PyPI HTTP service",configure_private_pypi_service)
 proxy=f"""http_port {ADMIN_IP}:{PROXY_PORT}
acl allowed_clients src 100.64.0.0/10 172.16.0.0/12 127.0.0.1/32
acl local_domains dstdomain .umn.internal
acl nexora_domain dstdomain nexora.umn.internal
acl pypi_domain dstdomain pypi.api.umn.internal
acl private_dst dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.168.0.0/16 224.0.0.0/4 240.0.0.0/4 ::/128 ::1/128 fc00::/7 fe80::/10
acl Safe_ports port 80 443
acl SSL_ports port 443
acl CONNECT method CONNECT
http_access deny !allowed_clients
http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow nexora_domain
http_access allow pypi_domain
http_access deny local_domains
http_access deny private_dst
http_access allow all
cache deny all
access_log stdio:/var/log/squid/access.log
"""
 def configure_squid():
  target=Path("/etc/squid/squid.conf")
  current=target.read_text() if target.is_file() else ""
  active=run(["sudo","systemctl","is-active","squid"],check=False)
  is_active=active.returncode==0 and active.stdout.strip()=="active"
  changed=current!=proxy
  if changed:
   tmp=Path("/tmp/umn-nexora-squid.conf");tmp.write_text(proxy)
   run(["sudo","install","-m","0644",str(tmp),str(target)]);tmp.unlink(missing_ok=True)
  if not is_active:
   # Fresh GitHub runners have Squid stopped by the Admin bootstrap.
   # Starting an inactive unit avoids the unnecessary stop phase of restart.
   run(["sudo","systemctl","start","squid"])
   print("[NEXORA startup] Squid started with "+("updated" if changed else "existing")+" configuration.",flush=True)
  elif changed:
   reconfigure=run(["sudo","squid","-k","reconfigure"],check=False)
   if reconfigure.returncode:
    print("[NEXORA startup] Squid hot-reload failed; falling back to a controlled service restart.",flush=True)
    run(["sudo","systemctl","restart","squid"])
    print("[NEXORA startup] Active Squid service restarted for configuration change.",flush=True)
   else:print("[NEXORA startup] Active Squid configuration hot-reloaded without restarting the service.",flush=True)
  else:print("[NEXORA startup] Existing Squid configuration and service reused.",flush=True)
  run(["sudo","systemctl","enable","squid"])
 timed("Squid proxy configuration/start",configure_squid)

 def verify_pip_sources():
  # Mandatory: prove the private NEXORA wheel is downloadable. Public fallback
  # is tested separately and never makes Hub startup depend on public PyPI uptime.
  test_dir=Path(tempfile.mkdtemp(prefix="umn-nexora-pip-smoke-"))
  private_url=f"http://{ADMIN_IP}:{PYPI_PORT}/simple"
  private_env=os.environ.copy()
  private_env.update({
   "HTTP_PROXY":f"http://{ADMIN_IP}:{PROXY_PORT}",
   "HTTPS_PROXY":f"http://{ADMIN_IP}:{PROXY_PORT}",
   "NO_PROXY":f"{ADMIN_IP},127.0.0.1,localhost",
   "no_proxy":f"{ADMIN_IP},127.0.0.1,localhost",
  })
  private=subprocess.run(
   [str(VENV/"bin"/"python"),"-m","pip","download","--disable-pip-version-check",
    "--no-cache-dir","--retries","1","--timeout","12","--no-deps",
    "--index-url",private_url,"--trusted-host",ADMIN_IP,"nexora==1.4.0","--dest",str(test_dir)],
   text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=private_env,timeout=90)
  if private.returncode or not list(test_dir.glob("nexora-1.4.0-*.whl")):
   raise RuntimeError("Private NEXORA PyPI wheel download smoke test failed:\\n"+private.stdout[-5000:])
  print("[NEXORA PyPI] Private index delivered nexora==1.4.0 successfully.",flush=True)
  public=subprocess.run(
   [str(VENV/"bin"/"python"),"-m","pip","download","--disable-pip-version-check",
    "--no-cache-dir","--retries","1","--timeout","12","--no-deps",
    "--index-url",private_url,"--extra-index-url","https://pypi.org/simple",
    "--trusted-host",ADMIN_IP,"certifi","--dest",str(test_dir)],
   text=True,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,env=private_env,timeout=90)
  if public.returncode or not list(test_dir.glob("certifi-*.whl")):
   print("[NEXORA PyPI] WARNING: public PyPI fallback smoke test did not complete; the public fallback remains configured. "+public.stdout[-1800:],flush=True)
  else:
   print("[NEXORA PyPI] Public PyPI fallback delivered certifi successfully.",flush=True)
  shutil.rmtree(test_dir,ignore_errors=True)
 timed("private and public pip source smoke tests",verify_pip_sources)

 def configure_private_hub_api_firewall():
  # Single-user containers reach only the Hub API over Tailscale. Keep port
  # 8091 off the public interface and accept peers from the private Tailscale
  # address range; per-container egress rules restrict which containers use it.
  rules=[
   ["-i","tailscale0","-s","100.64.0.0/10","-d",ADMIN_IP,"-p","tcp","--dport","8091","-j","ACCEPT"],
   # Local Hub/proxy processes connect to the Tailscale-bound listener through lo.
   ["-i","lo","-d",ADMIN_IP,"-p","tcp","--dport","8091","-j","ACCEPT"],
  ]
  for rule in rules:
   check=run(["sudo","iptables","-C","INPUT",*rule],check=False)
   if check.returncode:
    run(["sudo","iptables","-I","INPUT","1",*rule])
  print("[NEXORA startup] Private Hub API firewall allows TCP 8091 on tailscale0 and local loopback only.",flush=True)
 timed("Private Tailscale Hub API firewall",configure_private_hub_api_firewall)
 secret_file=DATA/"cookie_secret"
 if secret_file.is_symlink():raise RuntimeError("NEXORA cookie_secret must not be a symbolic link.")
 existing_secret=""
 if secret_file.exists():
  try:existing_secret=secret_file.read_text(encoding="ascii").strip()
  except (UnicodeDecodeError,OSError):existing_secret=""
 # JupyterHub reads this file as UTF-8 hex, not raw binary. Replace the old
 # binary token once, then preserve the valid 256-bit secret across restarts.
 if not re.fullmatch(r"[0-9a-fA-F]{64}",existing_secret):
  temp_secret=DATA/"cookie_secret.tmp"
  temp_secret.write_text(secrets.token_hex(32),encoding="ascii")
  os.chmod(temp_secret,0o600)
  os.replace(temp_secret,secret_file)
 os.chmod(secret_file,0o600)
 os.chmod(DATA,0o700)
 (DATA/"workspaces").mkdir(parents=True,exist_ok=True)
 os.chmod(DATA/"workspaces",0o700)
 proxy_token=DATA/"proxy_auth_token"
 if not proxy_token.exists():proxy_token.write_text(secrets.token_urlsafe(48))
 os.chmod(proxy_token,0o600)
 private_key=os.environ.get("UMN_GH_APP_PRIVATE_KEY","").replace("\\r\\n","\n").replace("\\n","\n")
 dashboard_password=os.environ.get("UMN_DASHBOARD_PASSWORD","")
 values={
  "UMN_ADMIN_TAILSCALE_IP":ADMIN_IP,
  "UMN_INSTANCE_REGISTRY_PATH":str(ROOT/"database"/"instances.json"),
  "UMN_NEXORA_DATA_DIR":str(DATA),
  "UMN_NEXORA_DB_PATH":str(DATA/"nexora.sqlite3"),
  "UMN_NEXORA_PUBLIC_URL":"https://nexora.umn.internal",
  "UMN_NEXORA_PROXY_PORT":str(PROXY_PORT),
  "UMN_GH_APP_PRIVATE_KEY_B64":base64.b64encode(private_key.encode()).decode(),
  "UMN_DASHBOARD_PASSWORD_B64":base64.b64encode(dashboard_password.encode()).decode(),
  "UMN_ROOT_CA_CERT_PATH":str(ROOT/"runtime"/"umn-root-ca.crt"),
  "CONFIGPROXY_AUTH_TOKEN":proxy_token.read_text().strip(),
  "UMN_NEXORA_DEFAULT_CPUS":os.environ.get("UMN_NEXORA_DEFAULT_CPUS","3"),
  "UMN_NEXORA_DEFAULT_MEMORY":os.environ.get("UMN_NEXORA_DEFAULT_MEMORY","12g"),
  "UMN_NEXORA_WORKSPACE_LIMIT":os.environ.get("UMN_NEXORA_WORKSPACE_LIMIT","10g"),
  "UMN_NEXORA_SNAPSHOT_SECONDS":os.environ.get("UMN_NEXORA_SNAPSHOT_SECONDS","60"),
  "UMN_NEXORA_CPU_STOP_SECONDS":os.environ.get("UMN_NEXORA_CPU_STOP_SECONDS","0"),
 }
 env_text="".join(k+"="+v.replace("\n","")+"\n" for k,v in values.items())
 tmp=Path("/tmp/umn-nexora.env");tmp.write_text(env_text);run(["sudo","install","-m","0600",str(tmp),str(ENV_FILE)]);tmp.unlink(missing_ok=True)
 unit=f"""[Unit]
Description=UMN NEXORA JupyterHub
After=network-online.target tailscaled.service docker.service squid.service
Wants=network-online.target tailscaled.service
[Service]
Type=simple
EnvironmentFile={ENV_FILE}
Environment=PYTHONPATH={ROOT}
Environment=PYTHONUNBUFFERED=1
WorkingDirectory={ROOT}
ExecStart={VENV}/bin/jupyterhub -f {ROOT}/server/umn_nexora_config.py
Restart=on-failure
RestartSec=5
TimeoutStartSec=1800
KillMode=control-group
[Install]
WantedBy=multi-user.target
"""
 tmp=Path("/tmp/umn-nexora.service");tmp.write_text(unit);run(["sudo","install","-m","0644",str(tmp),str(UNIT)]);tmp.unlink(missing_ok=True)
 signup_unit=f"""[Unit]
Description=UMN NEXORA standalone signup and email verification
After=network-online.target umn-nexora.service
Wants=network-online.target
[Service]
Type=simple
EnvironmentFile={ENV_FILE}
Environment=PYTHONPATH={ROOT}
Environment=PYTHONUNBUFFERED=1
WorkingDirectory={ROOT}
ExecStart={VENV}/bin/python -m server.umn_nexora_signup
Restart=on-failure
RestartSec=3
[Install]
WantedBy=multi-user.target
"""
 tmp=Path("/tmp/umn-nexora-signup.service");tmp.write_text(signup_unit);run(["sudo","install","-m","0644",str(tmp),str(SIGNUP_UNIT)]);tmp.unlink(missing_ok=True)
 onboarding_unit=f"""[Unit]
Description=UMN NEXORA verified-account welcome email delivery
After=network-online.target umn-nexora-signup.service
Wants=network-online.target
[Service]
Type=oneshot
EnvironmentFile={ENV_FILE}
Environment=PYTHONPATH={ROOT}
Environment=PYTHONUNBUFFERED=1
WorkingDirectory={ROOT}
ExecStart={VENV}/bin/python -m server.umn_nexora_onboarding
"""
 tmp=Path("/tmp/umn-nexora-onboarding.service");tmp.write_text(onboarding_unit);run(["sudo","install","-m","0644",str(tmp),str(ONBOARDING_UNIT)]);tmp.unlink(missing_ok=True)
 onboarding_timer="""[Unit]
Description=Retry pending UMN NEXORA welcome emails

[Timer]
OnBootSec=5min
OnUnitActiveSec=15min
RandomizedDelaySec=60
Persistent=true
Unit=umn-nexora-onboarding.service

[Install]
WantedBy=timers.target
"""
 tmp=Path("/tmp/umn-nexora-onboarding.timer");tmp.write_text(onboarding_timer);run(["sudo","install","-m","0644",str(tmp),str(ONBOARDING_TIMER)]);tmp.unlink(missing_ok=True)
 # Validate imports and the complete JupyterHub config before touching the live unit.
 preflight=timed("JupyterHub configuration preflight",lambda:run(["sudo","env",f"PYTHONPATH={ROOT}",f"UMN_ADMIN_TAILSCALE_IP={ADMIN_IP}",str(VENV/"bin"/"jupyterhub"),"-f",str(ROOT/"server"/"umn_nexora_config.py"),"--show-config"],check=False))
 if preflight.returncode:raise RuntimeError("NEXORA JupyterHub configuration preflight failed:\\n"+preflight.stdout[-12000:])
 run(["sudo","systemctl","stop","umn-nexora.service"],check=False)
 print("Persistent-data protection active: legacy NEXORA account/workspace cleanup is disabled.")
 run(["sudo","systemctl","daemon-reload"])
 run(["sudo","systemctl","enable","umn-nexora.service","umn-nexora-signup.service"])
 run(["sudo","systemctl","enable","--now","umn-nexora-onboarding.timer"])
 timed("systemd service restart",lambda:run(["sudo","systemctl","restart","umn-nexora.service"]))
 timed("standalone signup service restart",lambda:run(["sudo","systemctl","restart","umn-nexora-signup.service"]))
 # Type=simple only confirms that the process was forked. It does NOT mean
 # JupyterHub's proxy is listening; wait for its real health endpoint.
 ready=False
 ready_started=time.monotonic()
 for attempt in range(90):
  status=run(["sudo","systemctl","is-active","umn-nexora.service"],check=False)
  probe=run(["curl","--noproxy","*","--fail","--silent","--show-error","--max-time","2","http://127.0.0.1:8000/hub/health"],check=False)
  signup_status=run(["sudo","systemctl","is-active","umn-nexora-signup.service"],check=False)
  signup_probe=run(["curl","--noproxy","*","--fail","--silent","--show-error","--max-time","2","http://127.0.0.1:8002/health"],check=False)
  if status.returncode==0 and status.stdout.strip()=="active" and probe.returncode==0 and signup_status.returncode==0 and signup_status.stdout.strip()=="active" and signup_probe.returncode==0:
   ready=True;break
  time.sleep(2)
 print(f"[NEXORA startup] HTTP readiness gate: {time.monotonic()-ready_started:.1f}s",flush=True)
 if not ready:
  journal=run(["sudo","journalctl","-u","umn-nexora.service","-u","umn-nexora-signup.service","--no-pager","-n","160"],check=False)
  listeners=run(["sudo","ss","-ltnp"],check=False)
  raise RuntimeError("NEXORA failed its 180-second HTTP readiness check.\\n--- systemd journal ---\\n"+journal.stdout[-12000:]+"\\n--- listening TCP sockets ---\\n"+listeners.stdout[-4000:])
 print("UMN NEXORA Hub HTTP health check passed on 127.0.0.1:8000; standalone signup HTTP health check passed on 127.0.0.1:8002.")

def main():
 action=sys.argv[1] if len(sys.argv)>1 else "status"
 if action=="install":install()
 elif action in {"start","stop","restart","status"}:
  run(["sudo","systemctl",action,"umn-nexora.service","umn-nexora-signup.service"])
  if action=="status":run(["sudo","systemctl","--no-pager","--full","status","umn-nexora.service","umn-nexora-signup.service"],check=False)
 else:raise SystemExit("usage: umn-nexora-service.py install|start|stop|restart|status")
if __name__=="__main__":main()
