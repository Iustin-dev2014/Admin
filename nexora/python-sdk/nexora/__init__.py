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


def _request(method: str, payload: dict | None = None):
    token = os.environ.get("NEXORA_PAGES_TOKEN", "").strip()
    endpoint = os.environ.get(
        "NEXORA_PAGES_API_URL",
        "https://nexora.umn.internal/hub/nexora/api/pages",
    ).strip()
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


def publish(port: int = 8080, subdomain: str | None = None, public: bool = True) -> str:
    """Publish the current session's HTTP service at https://<subdomain>.pages.umn.internal."""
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
    if public is not True:
        raise ValueError("Only public Pages deployments are currently supported; use public=True.")
    result = _request("POST", {"port": port, "subdomain": slug, "public": True})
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


__all__ = ["publish", "unpublish", "list_pages"]
