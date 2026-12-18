"""JupyterHub configuration for UMN NEXORA."""
import os
from pathlib import Path
from server.umn_nexora_hub import configure

root=Path(__file__).resolve().parents[1]
data=Path(os.environ.get("UMN_NEXORA_DATA_DIR",root/"runtime"/"umn-cloud-data"/"nexora"))
data.mkdir(parents=True,exist_ok=True)
c=get_config()
c.JupyterHub.bind_url="http://127.0.0.1:8000"
# Nextcloud Apache owns 8081; keep the private JupyterHub API on its own port.
c.JupyterHub.hub_port=8091
c.JupyterHub.hub_bind_url="http://127.0.0.1:8091"
c.JupyterHub.hub_connect_url="http://127.0.0.1:8091"
c.JupyterHub.db_url="sqlite:///"+str(data/"jupyterhub.sqlite")
c.JupyterHub.cookie_secret_file=str(data/"cookie_secret")
c.JupyterHub.cleanup_servers=False
c.JupyterHub.default_url="/lab"
c.JupyterHub.log_level="INFO"
c.JupyterHub.concurrent_spawn_limit=4
c.JupyterHub.cookie_max_age_days=7
# Nginx is the only trusted downstream proxy; consume its forwarded client IP.
c.JupyterHub.trusted_downstream_ips=["127.0.0.1"]
c.JupyterHub.allow_named_servers=False
c.Spawner.start_timeout=1800
c.Spawner.http_timeout=180
c.Spawner.poll_interval=30
c.Spawner.default_url="/lab"
c.Authenticator.allow_all=True
configure(c)
