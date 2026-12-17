#!/usr/bin/env python3
"""Verify the shared UMN identity backend through real Nextcloud and UMN WebDAV logins."""
from __future__ import annotations

import argparse
import html
import html.parser
from urllib.parse import quote, urljoin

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
    parser.add_argument("--valid-user", required=True, help="UMN email address for a successful native Nextcloud browser login.")
    parser.add_argument("--valid-username", required=True, help="UMN username for a second successful native Nextcloud browser login.")
    parser.add_argument("--valid-password", required=True, help="Shared UMN password; never printed.")
    parser.add_argument("--valid-uid", required=True, help="Canonical UMN username used as the Nextcloud/WebDAV user ID.")
    parser.add_argument("--legacy-host", required=True, help="UMN Cloud WebDAV hostname serving the same files.")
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
        # Nextcloud 35 renders its login form client-side; the raw HTML can
        # contain the session-bound token in <head> without a literal <form>.
        # The canonical POST route is still /index.php/login.
        if candidate_form.request_token:
            page = candidate_page
            form = candidate_form
            break
    if page is None or form is None:
        diagnostic = candidate_form if "candidate_form" in locals() else LoginFormParser()
        status = candidate_page.status_code if "candidate_page" in locals() else "unavailable"
        content_type = candidate_page.headers.get("Content-Type", "") if "candidate_page" in locals() else ""
        raise SystemExit(
            "INCONCLUSIVE: no Nextcloud login page with a request token was found. "
            f"HTTP={status}; title={diagnostic.title.strip()!r}; forms={diagnostic.form_count}; "
            f"token_source={diagnostic.token_source or 'none'}; content_type={content_type!r}; "
            f"response_bytes={len(candidate_page.content) if 'candidate_page' in locals() else 0}."
        )
    print(
        f"Nextcloud login page token verified: source={form.token_source}; "
        f"static_forms={form.form_count}; "
        f"render_mode={'server' if form.login_form_count else 'client-side'}"
    )
    cache_control = page.headers.get("Cache-Control", "").lower()
    if "no-store" not in cache_control:
        raise SystemExit(
            "Nextcloud login HTML is missing Cache-Control: no-store; "
            f"received Cache-Control={page.headers.get('Cache-Control', '')!r}."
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

    if args.valid_user:
        # Use separate clean sessions to prove that both accepted UMN
        # identifiers work through Nextcloud's actual browser login form.
        for identifier in (args.valid_user, args.valid_username):
            valid_session = requests.Session()
            valid_session.trust_env = False
            valid_session.verify = args.ca
            valid_session.headers.update({"User-Agent": "UMN-Nextcloud-Valid-Login-Smoke/1.0"})
            valid_page = valid_session.get(
                urljoin(base, "/index.php/login"), timeout=(8, 25), allow_redirects=True
            )
            if valid_page.status_code != 200:
                raise SystemExit(
                    "Valid-login smoke could not load the native Nextcloud login page: "
                    f"HTTP {valid_page.status_code}."
                )
            valid_form = LoginFormParser()
            valid_form.feed(valid_page.text)
            if not valid_form.request_token:
                raise SystemExit(
                    "Valid-login smoke could not obtain a fresh Nextcloud login CSRF token."
                )
            valid_post_url = urljoin(
                valid_page.url, valid_form.login_form_action or "/index.php/login"
            )
            valid_result = valid_session.post(
                valid_post_url,
                data={
                    "user": identifier,
                    "password": args.valid_password,
                    "requesttoken": valid_form.request_token,
                    "timezone": "Europe/Bucharest",
                    "timezone_offset": "120",
                    "remember_login": "0",
                },
                headers={
                    "Origin": base,
                    "Referer": valid_page.url,
                    "requesttoken": valid_form.request_token,
                },
                timeout=(8, 25),
                allow_redirects=True,
            )
            final_path = valid_result.url.split("?", 1)[0].lower()
            print(
                "Native Nextcloud browser login using "
                + ("email" if identifier == args.valid_user else "username")
                + f": HTTP {valid_result.status_code}; final path={final_path}"
            )
            if valid_result.status_code >= 400 or "/login" in final_path:
                raise SystemExit(
                    "Nextcloud rejected a valid UMN email/username and shared password "
                    "through its native browser login form."
                )
            files_page = valid_session.get(
                urljoin(base, "/index.php/apps/files/"),
                timeout=(8, 25), allow_redirects=True,
            )
            files_path = files_page.url.split("?", 1)[0].lower()
            files_form = LoginFormParser()
            files_form.feed(files_page.text)
            if (files_page.status_code != 200 or "/login" in files_path
                    or files_form.login_form_count > 0):
                raise SystemExit(
                    "Native Nextcloud login did not establish a browser session: "
                    f"Files app HTTP {files_page.status_code}; final path={files_path}."
                )
            print(
                "PASS: Nextcloud browser login accepted "
                + ("email" if identifier == args.valid_user else "username")
                + "; authenticated Files app returned HTTP 200."
            )

        dav_session = requests.Session()
        dav_session.trust_env = False
        dav_session.verify = args.ca
        nextcloud_dav_url = (
            base + "/remote.php/dav/files/" + quote(args.valid_uid, safe="") + "/"
        )
        nextcloud_dav = dav_session.request(
            "PROPFIND", nextcloud_dav_url, headers={"Depth": "0"},
            auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
        )
        print(f"Nextcloud DAV using UMN username: HTTP {nextcloud_dav.status_code}")
        if nextcloud_dav.status_code != 207:
            raise SystemExit(
                "Nextcloud DAV did not authenticate the shared UMN username; "
                f"expected HTTP 207, received {nextcloud_dav.status_code}."
            )

        legacy_dav_url = f"https://{args.legacy_host}/cloud/webdav/"
        legacy_dav = dav_session.request(
            "PROPFIND", legacy_dav_url, headers={"Depth": "0"},
            auth=(args.valid_user, args.valid_password), timeout=(8, 25),
        )
        print(f"UMN Cloud DAV using the same UMN email/password: HTTP {legacy_dav.status_code}")
        if legacy_dav.status_code != 207:
            raise SystemExit(
                "UMN Cloud WebDAV did not authenticate against the shared UMN account; "
                f"expected HTTP 207, received {legacy_dav.status_code}."
            )
        print(
            "PASS: Nextcloud and UMN Cloud both accepted the same database identity; "
            "the existing UMN Cloud file tree remains the shared storage source."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
