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
        self.login_form_action = ""
        self.current_form: dict[str, object] | None = None
        self.form_count = 0
        self.login_form_count = 0
        self.token_source = ""
        self.title = ""
        self.in_title = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        # Nextcloud 35 exposes the page token on <head>. It is valid only when
        # paired with the actual login form returned in the same response.
        if tag == "head" and values.get("data-requesttoken"):
            self.request_token = values["data-requesttoken"] or ""
            self.token_source = "head[data-requesttoken]"
        if tag == "title":
            self.in_title = True
        if tag == "form":
            self.form_count += 1
            if self.current_form is None:
                self.current_form = {"action": values.get("action") or "", "fields": set()}
        elif tag == "input" and self.current_form is not None:
            name = values.get("name") or ""
            fields = self.current_form["fields"]
            if isinstance(fields, set) and name:
                fields.add(name)
            if name == "requesttoken" and values.get("value") and not self.request_token:
                self.request_token = values["value"] or ""
                self.token_source = "form input"

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self.in_title = False
        if tag == "form" and self.current_form is not None:
            fields = self.current_form["fields"]
            if isinstance(fields, set) and {"user", "password"}.issubset(fields):
                self.login_form_count += 1
                self.login_form_action = str(self.current_form["action"] or "")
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
        if candidate_form.request_token and candidate_form.login_form_count:
            page = candidate_page
            form = candidate_form
            break
    if page is None or form is None:
        diagnostic = candidate_form if "candidate_form" in locals() else LoginFormParser()
        status = candidate_page.status_code if "candidate_page" in locals() else "unavailable"
        content_type = candidate_page.headers.get("Content-Type", "") if "candidate_page" in locals() else ""
        raise SystemExit(
            "INCONCLUSIVE: no real Nextcloud login form with user/password fields and a request token was found. "
            f"HTTP={status}; title={diagnostic.title.strip()!r}; forms={diagnostic.form_count}; "
            f"login_forms={diagnostic.login_form_count}; token_source={diagnostic.token_source or 'none'}; "
            f"content_type={content_type!r}; "
            f"response_bytes={len(candidate_page.content) if 'candidate_page' in locals() else 0}. "
            "No synthetic login POST was sent."
        )
    print(
        f"Login form verified: forms={form.form_count}; login_forms={form.login_form_count}; "
        f"token source={form.token_source}; action={form.login_form_action or '(current URL)'}"
    )
    cookie_metadata = sorted({
        (cookie.name, cookie.domain, cookie.path, bool(cookie.secure),
         bool(cookie.has_nonstandard_attr("HttpOnly")),
         cookie.get_nonstandard_attr("SameSite", ""))
        for cookie in session.cookies
    })
    print("Session cookie metadata (values withheld): " + repr(cookie_metadata))
    if not cookie_metadata:
        raise SystemExit("Nextcloud login page did not set any session/security cookies.")

    post_url = urljoin(page.url, form.login_form_action or page.url)
    payload = {
        "user": "umn-auth-smoke-" + uuid.uuid4().hex[:16],
        "password": uuid.uuid4().hex,
        "requesttoken": form.request_token,
        "timezone": "Europe/Bucharest",
        "timezone_offset": "120",
        "remember_login": "0",
    }
    result = session.post(
        post_url,
        data=payload,
        headers={"Origin": base, "Referer": page.url},
        timeout=(8, 25),
        allow_redirects=True,
    )
    print(f"Login POST with intentionally invalid account: HTTP {result.status_code}")
    for hop in result.history:
        print(f"Login redirect: HTTP {hop.status_code}; path={hop.url.split('?', 1)[0]}; "
              f"location={hop.headers.get('Location', '').split('?', 1)[0]}")
    print(f"Login final response path={result.url.split('?', 1)[0]}")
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
    print("PASS: A real Nextcloud login form was found; the fresh CSRF/session token was accepted for the invalid-account probe.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
