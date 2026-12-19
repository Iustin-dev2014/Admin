"""JupyterHub configuration for UMN NEXORA."""
import os
from pathlib import Path
from server.umn_nexora_hub import configure

root=Path(__file__).resolve().parents[1]
data=Path(os.environ.get("UMN_NEXORA_DATA_DIR",root/"runtime"/"umn-cloud-data"/"nexora"))
data.mkdir(parents=True,exist_ok=True)
c=get_config()
admin_ip=os.environ.get("UMN_ADMIN_TAILSCALE_IP","").strip()
if not admin_ip:
    raise RuntimeError("UMN_ADMIN_TAILSCALE_IP is required for the private NEXORA Hub API listener.")
c.JupyterHub.bind_url="http://127.0.0.1:8000"
# The public proxy remains loopback-only. Bind the internal Hub API only to
# the Admin node's Tailscale address so isolated single-user containers can
# reach it without relying on private DNS or a proxy-aware Tornado client.
c.JupyterHub.hub_port=8091
c.JupyterHub.hub_bind_url=f"http://{admin_ip}:8091"
c.JupyterHub.hub_connect_url=f"http://{admin_ip}:8091"
c.JupyterHub.db_url="sqlite:///"+str(data/"jupyterhub.sqlite")
c.JupyterHub.cookie_secret_file=str(data/"cookie_secret")
c.JupyterHub.cleanup_servers=False
c.JupyterHub.log_level="INFO"
c.JupyterHub.concurrent_spawn_limit=4
c.JupyterHub.cookie_max_age_days=7
# Nginx is the only trusted downstream proxy; consume its forwarded client IP.
c.JupyterHub.trusted_downstream_ips=["127.0.0.1",admin_ip]
c.JupyterHub.allow_named_servers=False
# The single-user server token may stop only its own default server. The
# container poweroff shim uses this narrow scope so Hub can checkpoint the
# encrypted workspace before stopping the container.
c.Spawner.server_token_scopes=["access:servers!server","delete:servers!server","users:activity!user"]
c.Spawner.start_timeout=1800
c.Spawner.http_timeout=180
c.Spawner.poll_interval=30
c.Spawner.default_url="/lab"
c.Authenticator.allow_all=True
configure(c)
