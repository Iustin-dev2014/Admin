#!/usr/bin/env python3
"""Exercise Nextcloud's real login CSRF/session flow through the public private-HTTPS ingress.

A deliberately nonexistent account is used: this verifies that the session token
is accepted without attempting to authenticate a real user or sending email.
"""
from __future__ import annotations

import argparse
import html
import html.parser
import re
import uuid
from urllib.parse import urljoin

import requests


class LoginFormParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.request_token = ""
        self.action = "/login"
        self.current_form: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if tag == "form" and self.current_form is None:
            self.current_form = {"action": values.get("action") or "/login", "token": ""}
        elif tag == "input" and self.current_form is not None:
            if values.get("name") == "requesttoken":
                self.current_form["token"] = values.get("value") or ""

    def handle_endtag(self, tag: str) -> None:
        if tag == "form" and self.current_form is not None:
            if self.current_form["token"] and not self.request_token:
                self.request_token = self.current_form["token"]
                self.action = self.current_form["action"]
            self.current_form = None


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="cloud.umn.internal")
    parser.add_argument("--ca", required=True)
    args = parser.parse_args()
    base = f"https://{args.host}"

    session = requests.Session()
    session.trust_env = False
    session.verify = args.ca
    session.headers.update({"User-Agent": "UMN-Nextcloud-Auth-Smoke/1.0"})

    page = None
    form = None
    for login_path in ("/index.php/login", "/login", "/"):
        candidate_page = session.get(
            urljoin(base, login_path), timeout=(8, 25), allow_redirects=True
        )
        print(
            f"Login probe {login_path}: HTTP {candidate_page.status_code}; "
            f"final URL path={candidate_page.url.split('?', 1)[0]}"
        )
        if candidate_page.status_code != 200:
            continue
        candidate_form = LoginFormParser()
        candidate_form.feed(candidate_page.text)
        if candidate_form.request_token:
            page = candidate_page
            form = candidate_form
            break
    if page is None or form is None:
        raise SystemExit(
            "No Nextcloud login form with a requesttoken was found at /index.php/login, /login or /."
        )
    cookie_names = sorted({cookie.name for cookie in session.cookies})
    print("Session cookies received: " + (", ".join(cookie_names) if cookie_names else "(none)"))
    if not cookie_names:
        raise SystemExit("Nextcloud login page did not set any session/security cookies.")

    post_url = urljoin(page.url, form.action)
    payload = {
        "user": "umn-auth-smoke-" + uuid.uuid4().hex[:16],
        "password": uuid.uuid4().hex,
        "requesttoken": form.request_token,
        "timezone": "Europe/Bucharest",
        "timezone_offset": "120",
        "remember_login": "0",
    }
    result = session.post(post_url, data=payload, timeout=(8, 25), allow_redirects=True)
    print(f"Login POST with intentionally invalid account: HTTP {result.status_code}")
    visible = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", result.text)
    visible = html.unescape(re.sub(r"(?s)<[^>]+>", " ", visible)).lower()
    csrf_markers = (
        "session has expired",
        "token has expired",
        "csrf check failed",
        "tokenul sesiunii a expirat",
        "eroare de sesiune",
    )
    if any(marker in visible for marker in csrf_markers):
        raise SystemExit("Nextcloud rejected the freshly issued login CSRF/session token.")
    if result.status_code >= 500:
        raise SystemExit(f"Nextcloud login POST returned server error HTTP {result.status_code}.")
    if result.status_code not in (200, 400, 401, 403):
        raise SystemExit(f"Unexpected Nextcloud login POST status: HTTP {result.status_code}.")
    print("PASS: Nextcloud accepted the fresh CSRF/session token and processed the invalid-account login.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
