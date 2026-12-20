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
            result = json.loads(response.read(1024 * 1024).decode("utf-8"))
    except HTTPError as exc:
        detail = exc.read(4096).decode("utf-8", "replace")
        try:
            detail = json.loads(detail).get("message", detail)
        except Exception:
            pass
        raise RuntimeError(f"NEXORA Pages API returned HTTP {exc.code}: {detail}") from exc
    except (URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"Could not reach the NEXORA Pages service: {exc}") from exc
    return result


def publish(port: int = 8080, subdomain: str | None = None, public: bool = True,
            password: str | None = None, wake_on_request: bool = False) -> str:
    """Publish a page publicly or protect it with a password/UMN login.

    If public=False and password is omitted, visitors must sign in to UMN NEXORA.
    If public=False and password is supplied, visitors must enter that password.
    """
    if not isinstance(public, bool):
        raise ValueError("public must be True or False")
    if password is not None and (not isinstance(password, str) or not 8 <= len(password) <= 256):
        raise ValueError("password must contain 8–256 characters")
    if not isinstance(wake_on_request, bool):
        raise ValueError("wake_on_request must be True or False")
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
    result = _request("POST", {"port": port, "subdomain": slug, "public": public,
                               "password": password, "wake_on_request": wake_on_request})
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


__all__ = ["publish", "unpublish", "list_pages", "status", "list_jobs", "submit_job",
           "cancel_job", "extend_session", "list_versions", "restore_version",
           "share_workspace", "revoke_share"]
