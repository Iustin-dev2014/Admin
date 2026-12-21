from __future__ import annotations
import argparse,base64,getpass,json,os,pathlib,platform,secrets,ssl,urllib.request
from . import __version__
def _config_path():
    root=pathlib.Path(os.environ.get("UMN_VGPU_HOME",pathlib.Path.home()/".umn-vgpu"))
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    try:os.chmod(root,0o700)
    except OSError:pass
    return root/"device.json"
def _ssl_context(ca_file=None,ca_b64=None):
    if ca_file or os.environ.get("UMN_VGPU_CA_FILE"):
        return ssl.create_default_context(cafile=ca_file or os.environ["UMN_VGPU_CA_FILE"])
    encoded=ca_b64 or os.environ.get("UMN_VGPU_CA_PEM_B64","")
    if encoded:
        try:return ssl.create_default_context(cadata=base64.b64decode(encoded,validate=True).decode("ascii"))
        except Exception as exc:raise SystemExit("UMN VGPU root certificate environment is invalid.") from exc
    return ssl.create_default_context()
def _post(url,payload,context):
    req=urllib.request.Request(url,data=json.dumps(payload,separators=(",",":")).encode(),
      headers={"Content-Type":"application/json","User-Agent":"UMN-VGPU-Driver/"+__version__},method="POST")
    with urllib.request.urlopen(req,context=context,timeout=20) as r:return json.loads(r.read().decode())
def _machine():
    flags=""
    try:
        for line in pathlib.Path("/proc/cpuinfo").read_text().splitlines():
            if line.lower().startswith(("flags","features")):flags=" ".join(line.split(":",1)[1].split());break
    except OSError:pass
    return {"python":platform.python_version(),"platform":platform.platform(),"architecture":platform.machine(),
      "cpu":platform.processor() or platform.machine(),"logical_cpus":os.cpu_count() or 1,"simd":flags,"container":os.environ.get("container","local")}
def pair(args):
    code=args.code or getpass.getpass("UMN VGPU pairing code: ");server=args.server.rstrip("/")
    secret=secrets.token_urlsafe(48)
    result=_post(server+"/vgpu/api/pair",{"code":code,"device_secret":secret,"machine":_machine()},_ssl_context(args.ca_file))
    if not result.get("ok"):raise SystemExit("UMN VGPU pairing rejected: "+str(result.get("error","unknown")))
    target=_config_path();temp=target.with_suffix(".tmp")
    temp.write_text(json.dumps({"schema_version":2,"server":server,"device_id":result["device_id"],
      "device_secret":secret,"paired_at":result.get("paired_at"),"runtime":result.get("runtime",{}),"ca_pem_b64":os.environ.get("UMN_VGPU_CA_PEM_B64","")},indent=2)+"\n",encoding="utf-8")
    os.chmod(temp,0o600);os.replace(temp,target)
    print("UMN VGPU paired:",result["device_id"]);print("Local credential:",target,"(mode 0600)")
def status(args):
    p=_config_path()
    if not p.exists():raise SystemExit("Device not paired. Open UMN VGPU portal and select Pair Device.")
    data=json.loads(p.read_text())
    result=_post(data["server"]+"/vgpu/api/heartbeat",{"device_id":data["device_id"],
      "device_secret":data["device_secret"],"machine":_machine()},_ssl_context(args.ca_file,data.get("ca_pem_b64")))
    if not result.get("ok"):raise SystemExit("VGPU device unauthorized: "+str(result.get("error","unknown")))
    print(json.dumps(result,indent=2))
def benchmark(args):
    from .runtime import benchmark_ai
    print(json.dumps(benchmark_ai(args.size,args.repeats),indent=2))
def main():
    parser=argparse.ArgumentParser(prog="vgpu",description="UMN VGPU software driver")
    sub=parser.add_subparsers(dest="command",required=True)
    p=sub.add_parser("pair");p.add_argument("--code");p.add_argument("--server",default=os.environ.get("UMN_VGPU_SERVER","https://signup.api.umn.internal"));p.add_argument("--ca-file");p.set_defaults(func=pair)
    s=sub.add_parser("status");s.add_argument("--ca-file");s.set_defaults(func=status)
    b=sub.add_parser("benchmark-ai");b.add_argument("--size",type=int,default=256);b.add_argument("--repeats",type=int,default=5);b.set_defaults(func=benchmark)\n    args=parser.parse_args();args.func(args)
if __name__=="__main__":main()
