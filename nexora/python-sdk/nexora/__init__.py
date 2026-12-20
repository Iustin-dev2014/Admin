"""UMN NEXORA SDK.

Publish an HTTP service running inside the current notebook session:
    import nexora
    nexora.publish(port=8080, subdomain="iustin")
"""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen


def _context() -> ssl.SSLContext:
    encoded = os.environ.get("UMN_ROOT_CA_B64", "").strip()
    if not encoded:
        return ssl.create_default_context()
    try:
        pem = base64.b64decode(encoded, validate=True).decode("ascii")
    except Exception as exc:
        raise RuntimeError("NEXORA could not decode the UMN root certificate.") from exc
    return ssl.create_default_context(cadata=pem)


def _request(method: str, payload: dict | None = None, endpoint: str | None = None):
    token = os.environ.get("NEXORA_PAGES_TOKEN", "").strip()
    endpoint = (endpoint or os.environ.get(
        "NEXORA_PAGES_API_URL",
        "https://nexora.umn.internal/hub/nexora/api/pages",
    )).strip()
    if not token:
        raise RuntimeError("NEXORA Pages is available only inside an active UMN NEXORA notebook session.")
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    request = Request(
        endpoint,
        data=data,
        method=method,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "X-NEXORA-Pages-Token": token,
        },
    )
    try:
        with urlopen(request, context=_context(), timeout=20) as response:
            raw = response.read(1024 * 1024 + 1)
            if len(raw) > 1024 * 1024:
                raise RuntimeError("NEXORA Pages response exceeded 1 MiB.")
            text = raw.decode("utf-8", "replace")
            try:
                result = json.loads(text)
            except ValueError as exc:
                content_type = response.headers.get("Content-Type", "unknown")
                preview = re.sub(r"<[^>]+>", " ", text)[:500].strip()
                raise RuntimeError(
                    f"NEXORA Pages returned non-JSON HTTP {response.status} "
                    f"(Content-Type: {content_type}): {preview or text[:300]}"
                ) from exc
        if not isinstance(result, dict):
            raise RuntimeError("NEXORA Pages returned JSON that was not an object.")
    except HTTPError as exc:
        raw = exc.read(4096).decode("utf-8", "replace")
        try:
            payload = json.loads(raw)
            detail = payload.get("error") or payload.get("message") or payload.get("detail") or raw
        except Exception:
            detail = re.sub(r"<[^>]+>", " ", raw).strip()[:1200] or raw[:1200]
        raise RuntimeError(f"NEXORA Pages API returned HTTP {exc.code}: {detail}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Could not reach the NEXORA Pages service: {exc}") from exc
    return result


def publish(port: int = 8080, subdomain: str | None = None, public: bool = True,
            password: str | None = None, wake_on_request: bool = False,
            command: str | list[str] | None = None) -> str:
    """Publish a page publicly or protect it with a password/UMN login.

    Supplying password always protects the page with that password, even when
    public is left at its default True. If public=False and password is omitted,
    visitors must sign in to UMN NEXORA.
    """
    if not isinstance(public, bool):
        raise ValueError("public must be True or False")
    if password is not None and (not isinstance(password, str) or not 8 <= len(password) <= 256):
        raise ValueError("password must contain 8–256 characters")
    if not isinstance(wake_on_request, bool):
        raise ValueError("wake_on_request must be True or False")
    if wake_on_request and (not isinstance(command, (str, list)) or not command):
        raise ValueError("command is required when wake_on_request=True, for example command='python app.py'")
    if isinstance(command, str) and len(command) > 512:
        raise ValueError("command must be at most 512 characters")
    if isinstance(command, list) and (not 1 <= len(command) <= 32 or any(not isinstance(x, str) or not x or len(x) > 256 for x in command)):
        raise ValueError("command must contain 1–32 non-empty strings of at most 256 characters")
    try:
        port = int(port)
    except (TypeError, ValueError) as exc:
        raise ValueError("port must be an integer between 1024 and 65535") from exc
    if port != 8080:
        raise ValueError("NEXORA Pages currently publishes the notebook HTTP service on port 8080")
    if not isinstance(subdomain, str):
        raise ValueError("subdomain is required, for example subdomain='iustin'")
    slug = subdomain.strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", slug):
        raise ValueError("subdomain must be a DNS label of 1–63 lowercase letters, digits or hyphens")
    # Keep the wire contract explicit too: a password always disables
    # anonymous public access, even if public was left at its default True.
    effective_public = bool(public and password is None)
    result = _request("POST", {"port": port, "subdomain": slug, "public": effective_public,
                               "password": password, "wake_on_request": wake_on_request, "command": command})
    url = result.get("url")
    if not isinstance(url, str) or not url.startswith("https://"):
        raise RuntimeError("NEXORA Pages returned an invalid deployment URL.")
    print(f"UMN NEXORA Page published: {url}")
    return url


def unpublish(subdomain: str) -> bool:
    slug = str(subdomain or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", slug):
        raise ValueError("subdomain must be a valid DNS label")
    result = _request("DELETE", {"subdomain": slug})
    return bool(result.get("ok"))


def list_pages() -> list[dict]:
    result = _request("GET")
    pages = result.get("pages", [])
    return pages if isinstance(pages, list) else []


def _api_url(name: str) -> str:
    return os.environ.get(f"NEXORA_{name.upper()}_API_URL",
        f"https://nexora.umn.internal/hub/nexora/api/{name}").strip()


def status() -> dict:
    """Return live session, resource, timer, version, job and usage information."""
    return _request("GET", endpoint=_api_url("control"))


def list_jobs() -> list[dict]:
    result = _request("GET", endpoint=_api_url("jobs"))
    return result.get("jobs", []) if isinstance(result, dict) else []


def submit_job(code: str) -> dict:
    if not isinstance(code, str) or not code.strip():
        raise ValueError("code must be a non-empty string")
    return _request("POST", {"code": code}, endpoint=_api_url("jobs"))


def cancel_job(job_id: str) -> dict:
    return _request("POST", {"action": "cancel", "job_id": str(job_id)}, endpoint=_api_url("jobs"))


def extend_session() -> dict:
    return _request("POST", {"action": "extend"}, endpoint=_api_url("control"))


def list_versions() -> list[dict]:
    result = status()
    return result.get("versions", []) if isinstance(result, dict) else []


def restore_version(generation: str) -> dict:
    return _request("POST", {"action": "restore", "generation": str(generation)}, endpoint=_api_url("control"))


def share_workspace(recipient: str, permission: str = "view") -> dict:
    if permission not in ("view", "edit"):
        raise ValueError("permission must be 'view' or 'edit'")
    return _request("POST", {"action": "share", "recipient": recipient, "permission": permission},
                    endpoint=_api_url("control"))


def revoke_share(share_id: str) -> dict:
    return _request("POST", {"action": "revoke", "share_id": str(share_id)}, endpoint=_api_url("control"))




# Workspace and notebook utilities. Paths are confined to /workspace by default.
def _workspace_path(path: str = "."):
    from pathlib import Path
    root = Path(os.environ.get("NEXORA_WORKSPACE", "/workspace")).resolve()
    target = (root / str(path)).resolve()
    if target != root and root not in target.parents:
        raise ValueError("Workspace paths cannot escape /workspace")
    return target


def read_text(path: str, encoding: str = "utf-8") -> str:
    """Read a UTF-8 text file from the persistent notebook workspace."""
    return _workspace_path(path).read_text(encoding=encoding)


def write_text(path: str, content: str, encoding: str = "utf-8") -> str:
    """Atomically write a text file inside the persistent notebook workspace."""
    from pathlib import Path
    target = _workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".nexora-tmp")
    temporary.write_text(str(content), encoding=encoding)
    temporary.replace(target)
    return str(target)


def list_files(path: str = ".", pattern: str = "**/*") -> list[str]:
    """List workspace files using a pathlib glob pattern."""
    root = _workspace_path(path)
    if not root.is_dir():
        return []
    return sorted(str(p.relative_to(_workspace_path("."))) for p in root.glob(pattern) if p.is_file())


def make_directory(path: str) -> str:
    """Create a directory inside the workspace."""
    target = _workspace_path(path)
    target.mkdir(parents=True, exist_ok=True)
    return str(target)


def remove_path(path: str) -> bool:
    """Remove a workspace file or directory; refuses to remove the workspace root."""
    import shutil
    target = _workspace_path(path)
    if target == _workspace_path("."):
        raise ValueError("The workspace root cannot be removed")
    if target.is_dir() and not target.is_symlink():
        shutil.rmtree(target)
    elif target.exists() or target.is_symlink():
        target.unlink()
    return True


def run_command(args: list[str], timeout: int = 60, cwd: str = ".") -> dict:
    """Run an executable without a shell, inside the workspace, with a timeout."""
    import subprocess
    if not isinstance(args, (list, tuple)) or not args or not all(isinstance(x, str) for x in args):
        raise ValueError("args must be a non-empty list of strings")
    if not 1 <= int(timeout) <= 600:
        raise ValueError("timeout must be between 1 and 600 seconds")
    result = subprocess.run(list(args), cwd=_workspace_path(cwd), capture_output=True,
                            text=True, timeout=int(timeout), check=False)
    return {"exit_code": result.returncode, "stdout": result.stdout[-200000:],
            "stderr": result.stderr[-200000:], "duration_seconds": None}


def http_request(url: str, method: str = "GET", data=None, headers: dict | None = None,
                 timeout: int = 20, max_bytes: int = 5 * 1024 * 1024) -> dict:
    """Make an HTTPS/HTTP request and return status, headers and decoded body."""
    if not isinstance(url, str) or not url.startswith(("https://", "http://")):
        raise ValueError("url must be an http:// or https:// URL")
    if not 1 <= int(timeout) <= 120 or not 1 <= int(max_bytes) <= 20 * 1024 * 1024:
        raise ValueError("timeout or max_bytes is outside the supported range")
    body = data
    request_headers = {"User-Agent": "UMN-NEXORA-SDK/1.2"}
    if headers:
        request_headers.update({str(k): str(v) for k, v in headers.items()})
    if isinstance(data, (dict, list)):
        body = json.dumps(data).encode("utf-8")
        request_headers.setdefault("Content-Type", "application/json")
    elif isinstance(data, str):
        body = data.encode("utf-8")
    request = Request(url, data=body, headers=request_headers, method=method.upper())
    try:
        with urlopen(request, context=_context(), timeout=int(timeout)) as response:
            raw = response.read(int(max_bytes) + 1)
            if len(raw) > int(max_bytes):
                raise RuntimeError("HTTP response exceeded max_bytes")
            text_body = raw.decode("utf-8", "replace")
            content_type = response.headers.get("Content-Type", "")
            parsed = None
            if "json" in content_type.lower():
                try: parsed = json.loads(text_body)
                except ValueError: pass
            return {"status": response.status, "ok": 200 <= response.status < 300,
                    "headers": dict(response.headers.items()), "text": text_body, "json": parsed}
    except HTTPError as exc:
        raw = exc.read(int(max_bytes))
        text_body = raw.decode("utf-8", "replace")
        try: parsed = json.loads(text_body)
        except ValueError: parsed = None
        return {"status": exc.code, "ok": False, "headers": dict(exc.headers.items()),
                "text": text_body, "json": parsed}


def http_get(url: str, **kwargs) -> dict:
    return http_request(url, "GET", **kwargs)


def http_post(url: str, data=None, **kwargs) -> dict:
    return http_request(url, "POST", data=data, **kwargs)


def http_put(url: str, data=None, **kwargs) -> dict:
    return http_request(url, "PUT", data=data, **kwargs)


def http_delete(url: str, **kwargs) -> dict:
    return http_request(url, "DELETE", **kwargs)


def get_json(url: str, **kwargs):
    result = http_get(url, **kwargs)
    if not result["ok"]:
        raise RuntimeError(f"HTTP {result['status']}: {result['text'][:2000]}")
    if result["json"] is None:
        raise RuntimeError("The server did not return valid JSON.")
    return result["json"]


def post_json(url: str, payload: dict, **kwargs):
    result = http_post(url, data=payload, **kwargs)
    if not result["ok"]:
        raise RuntimeError(f"HTTP {result['status']}: {result['text'][:2000]}")
    if result["json"] is None:
        raise RuntimeError("The server did not return valid JSON.")
    return result["json"]


def download(url: str, destination: str, timeout: int = 60) -> str:
    """Download a URL into a workspace file, with TLS verification enabled."""
    result = http_get(url, timeout=timeout, max_bytes=20 * 1024 * 1024)
    if not result["ok"]:
        raise RuntimeError(f"Download failed with HTTP {result['status']}")
    return write_text(destination, result["text"])


def environment(name: str | None = None):
    """Read one environment variable or return a copy of the current environment."""
    if name is not None:
        return os.environ.get(str(name))
    return dict(os.environ)


def python_info() -> dict:
    import platform, sys
    return {"version": sys.version, "executable": sys.executable,
            "implementation": platform.python_implementation(), "platform": platform.platform()}


def system_info() -> dict:
    import os, platform, shutil
    usage = shutil.disk_usage(_workspace_path("."))
    return {"hostname": platform.node(), "platform": platform.platform(),
            "cpu_count": os.cpu_count(), "workspace_total_bytes": usage.total,
            "workspace_used_bytes": usage.used, "workspace_free_bytes": usage.free}


def list_processes() -> list[dict]:
    import subprocess
    result = subprocess.run(["ps", "-eo", "pid,ppid,%cpu,%mem,stat,comm"],
                            capture_output=True, text=True, check=False)
    return [{"line": line} for line in result.stdout.splitlines()[1:]] if result.returncode == 0 else []


def memory_info() -> dict:
    values = {}
    try:
        for line in open("/proc/meminfo", encoding="ascii"):
            key, raw = line.split(":", 1)
            parts = raw.split()
            if parts and parts[0].isdigit():
                values[key] = int(parts[0]) * (1024 if len(parts) > 1 and parts[1] == "kB" else 1)
    except OSError:
        pass
    return values


def cpu_count() -> int:
    import os
    return int(os.cpu_count() or 1)


def sleep(seconds: float = 1.0) -> None:
    import time
    value = float(seconds)
    if not 0 <= value <= 3600:
        raise ValueError("seconds must be between 0 and 3600")
    time.sleep(value)


def now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def notify(message: str) -> dict:
    """Create a local notebook notification payload for display in a cell."""
    from IPython.display import display, HTML
    safe = (str(message).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))
    display(HTML(f'<div style="padding:12px 16px;border-radius:10px;background:#e6fbf7;color:#123b3a">{safe}</div>'))
    return {"ok": True, "message": str(message)}


def table(rows, columns=None):
    """Display structured rows as a notebook table and return the input rows."""
    from IPython.display import display
    try:
        import pandas as pd
        frame = pd.DataFrame(rows, columns=columns)
        display(frame)
    except ImportError:
        display(rows)
    return rows


def progress(iterable, description: str = ""):
    """Wrap an iterable in a notebook progress bar when tqdm is installed."""
    try:
        from tqdm.auto import tqdm
        return tqdm(iterable, desc=description)
    except ImportError:
        return iterable


def json_pretty(value, indent: int = 2) -> str:
    return json.dumps(value, ensure_ascii=False, indent=indent, default=str)


def load_json(path: str):
    return json.loads(read_text(path))


def save_json(path: str, value, indent: int = 2) -> str:
    return write_text(path, json_pretty(value, indent=indent))


def copy_file(source: str, destination: str) -> str:
    import shutil
    src = _workspace_path(source)
    dst = _workspace_path(destination)
    if not src.is_file():
        raise FileNotFoundError(source)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return str(dst)


def move_file(source: str, destination: str) -> str:
    import shutil
    src = _workspace_path(source)
    dst = _workspace_path(destination)
    if not src.exists():
        raise FileNotFoundError(source)
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(src), str(dst))
    return str(dst)


def file_exists(path: str) -> bool:
    return _workspace_path(path).exists()


def file_size(path: str) -> int:
    return _workspace_path(path).stat().st_size


def append_text(path: str, content: str, encoding: str = "utf-8") -> str:
    target = _workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding=encoding) as stream:
        stream.write(str(content))
    return str(target)


def current_directory() -> str:
    return os.getcwd()


def set_current_directory(path: str) -> str:
    target = _workspace_path(path)
    if not target.is_dir():
        raise NotADirectoryError(path)
    os.chdir(target)
    return str(target)


def list_environment_keys() -> list[str]:
    return sorted(os.environ.keys())


def is_installed(package: str) -> bool:
    from importlib.util import find_spec
    return find_spec(str(package)) is not None


def package_version(package: str) -> str | None:
    from importlib.metadata import version, PackageNotFoundError
    try: return version(str(package))
    except PackageNotFoundError: return None


def install(package: str, upgrade: bool = False) -> dict:
    """Install a package using the UMN-managed PyPI mirror configured in this session."""
    import subprocess, sys
    args = [sys.executable, "-m", "pip", "install"]
    if upgrade: args.append("--upgrade")
    args.append(str(package))
    result = subprocess.run(args, capture_output=True, text=True, check=False, timeout=600)
    return {"exit_code": result.returncode, "stdout": result.stdout[-200000:],
            "stderr": result.stderr[-200000:]}


def upgrade_nexora() -> dict:
    return install("nexora", upgrade=True)


def page_url(subdomain: str) -> str:
    slug = str(subdomain).strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", slug):
        raise ValueError("Invalid Pages subdomain")
    return f"https://{slug}.pages.umn.internal"

__all__ = ["publish", "unpublish", "list_pages", "status", "list_jobs", "submit_job",
           "cancel_job", "extend_session", "list_versions", "restore_version",
           "share_workspace", "revoke_share", "read_text", "write_text", "list_files",
           "make_directory", "remove_path", "run_command", "http_request", "http_get",
           "http_post", "http_put", "http_delete", "get_json", "post_json", "download",
           "environment", "python_info", "system_info", "list_processes", "memory_info",
           "cpu_count", "sleep", "now", "notify", "table", "progress", "json_pretty",
           "load_json", "save_json", "copy_file", "move_file", "file_exists", "file_size",
           "append_text", "current_directory", "set_current_directory",
           "list_environment_keys", "is_installed", "package_version", "install",
           "upgrade_nexora", "page_url"]


# Broad, workspace-confined convenience utilities.
from .toolkit import *
from .toolkit import __all__ as _toolkit_all
__all__ += _toolkit_all
