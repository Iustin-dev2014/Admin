"""Admin-owned Tailscale ephemeral auth-key issuer shared by Admin services."""
from __future__ import annotations

import os
import requests


def make_tailscale_authkey(provider: str, target_tag: str | None = None) -> str:
    """Mint a one-use, pre-authorized ephemeral key with the Admin OAuth client."""
    client_id = os.environ.get("UMN_TS_ADMIN_CLIENT_ID", "").strip()
    client_secret = os.environ.get("UMN_TS_ADMIN_CLIENT_SECRET", "").strip()
    if not client_id or not client_secret:
        raise RuntimeError(
            "Admin Tailscale OAuth credentials are not available to the issuer service."
        )

    oauth_tag = os.environ.get("UMN_GPU_TAILSCALE_OAUTH_TAG", "tag:umn-admin").strip()
    issued_tag = (target_tag or os.environ.get("UMN_GPU_TAILSCALE_TAG", "tag:umn-gpu")).strip()
    if not oauth_tag.startswith("tag:") or not issued_tag.startswith("tag:"):
        raise RuntimeError("Tailscale OAuth issuer and target tags must use the tag: prefix.")
    if oauth_tag == issued_tag:
        raise RuntimeError("Ephemeral worker keys must use a dedicated tag, not tag:umn-admin.")

    token_response = requests.post(
        "https://api.tailscale.com/api/v2/oauth/token",
        data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
            "scope": "auth_keys",
            "tags": oauth_tag,
        },
        timeout=15,
    )
    if not token_response.ok:
        detail = str(getattr(token_response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not grant auth_keys for " + oauth_tag
            + " (HTTP " + str(token_response.status_code) + "). "
            + (("Tailscale response: " + detail) if detail else
               "Verify the existing OAuth client's auth_keys write permission and tag assignment.")
        )
    access_token = str(token_response.json().get("access_token") or "").strip()
    if not access_token:
        raise RuntimeError("Tailscale OAuth returned no access token for auth_keys.")

    payload = {
        "capabilities": {"devices": {"create": {
            "reusable": False,
            "ephemeral": True,
            "preauthorized": True,
            "tags": [issued_tag],
        }}},
        "expirySeconds": 3600,
        "description": ("UMN " + str(provider) + " runtime")[:50],
    }
    response = requests.post(
        "https://api.tailscale.com/api/v2/tailnet/-/keys",
        headers={"Authorization": "Bearer " + access_token},
        json=payload,
        timeout=15,
    )
    access_token = ""
    if not response.ok:
        detail = str(getattr(response, "text", "") or "").strip()[:700]
        raise RuntimeError(
            "Tailscale OAuth could not issue an ephemeral auth key for "
            + issued_tag + " using OAuth tag " + oauth_tag + " (HTTP "
            + str(response.status_code) + "). "
            + (("Tailscale response: " + detail) if detail else
               "The OAuth tag must own the target tag in the tailnet tagOwners policy.")
        )
    key = str(response.json().get("key") or "").strip()
    if not key.startswith("tskey-"):
        raise RuntimeError("Tailscale returned no valid ephemeral auth key.")
    return key
