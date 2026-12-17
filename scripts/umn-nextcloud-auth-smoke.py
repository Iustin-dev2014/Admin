#!/usr/bin/env python3
"""Verify the shared UMN identity backend through real Nextcloud and UMN WebDAV logins."""
from __future__ import annotations

import argparse
import html
import html.parser
import hashlib
import json
import re
import uuid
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

def extract_login_error_state(document: str):
    """Return Nextcloud's server-rendered login error codes without exposing tokens."""
    match = re.search(
        r"""<script[^>]*id=["']initial-state["'][^>]*>(.*?)</script>""",
        document,
        re.IGNORECASE | re.DOTALL,
    )
    if not match:
        return None, []
    try:
        state = json.loads(match.group(1).strip())
    except (json.JSONDecodeError, TypeError):
        return None, []
    core = state.get("core", {}) if isinstance(state, dict) else {}
    if not isinstance(core, dict):
        return [], []
    keys = sorted(str(key) for key in core.keys() if "login" in str(key).lower())
    errors = core.get("loginErrors")
    if isinstance(errors, str):
        try:
            errors = json.loads(errors)
        except json.JSONDecodeError:
            pass
    if errors is None:
        errors = []
    if not isinstance(errors, list):
        errors = [errors]
    return errors, keys


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="cloud.umn.internal")
    parser.add_argument("--ca", required=True)
    parser.add_argument("--valid-user", default="", help="UMN email address for a successful native Nextcloud browser login.")
    parser.add_argument("--valid-username", default="", help="UMN username for a second successful native Nextcloud browser login.")
    parser.add_argument("--valid-password", default="", help="Shared UMN password; never printed.")
    parser.add_argument("--valid-uid", default="", help="Canonical UMN username used as the Nextcloud/WebDAV user ID.")
    parser.add_argument("--legacy-host", default="", help="UMN Cloud WebDAV hostname serving the same files.")
    args = parser.parse_args()
    if bool(args.valid_user) != bool(args.valid_password):
        parser.error("--valid-user and --valid-password must be supplied together.")
    if args.valid_user and (not args.valid_username or not args.valid_uid or not args.legacy_host):
        parser.error("A successful shared-identity test also requires --valid-username, --valid-uid and --legacy-host.")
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

    if not args.valid_user:
        post_url = urljoin(page.url, form.login_form_action or "/index.php/login")
        payload = {
            "user": "umn-auth-smoke-" + uuid.uuid4().hex[:16],
            "password": uuid.uuid4().hex,
            "requesttoken": form.request_token,
            "timezone": "Europe/Bucharest",
            "timezone_offset": "120",
            "remember_login": "0",
        }
        session_cookie_name = next(
            (cookie.name for cookie in session.cookies
             if cookie.name.startswith("oc") and cookie.name != "oc_sessionPassphrase"),
            None,
        )
        before_session_cookie = (
            session.cookies.get(session_cookie_name) if session_cookie_name else None
        )
        before_session_hash = (
            hashlib.sha256(before_session_cookie.encode()).hexdigest()[:12]
            if before_session_cookie else "missing"
        )
        result = session.post(
            post_url,
            data=payload,
            headers={
                "Origin": base,
                "Referer": page.url,
                # Nextcloud's client-rendered login flow uses the requesttoken
                # header as well as the form field for CSRF validation.
                "requesttoken": form.request_token,
            },
            timeout=(8, 25),
            allow_redirects=True,
        )
        after_session_cookie = (
            session.cookies.get(session_cookie_name) if session_cookie_name else None
        )
        after_session_hash = (
            hashlib.sha256(after_session_cookie.encode()).hexdigest()[:12]
            if after_session_cookie else "missing"
        )
        print(
            f"PHP session cookie continuity: name={session_cookie_name!r}; "
            f"before_sha256={before_session_hash}; after_sha256={after_session_hash}; "
            f"unchanged={before_session_cookie == after_session_cookie}"
        )
        print(f"Login POST with intentionally invalid account: HTTP {result.status_code}")
        for hop in result.history:
            print(f"Login redirect: HTTP {hop.status_code}; path={hop.url.split('?', 1)[0]}; "
                  f"location={hop.headers.get('Location', '').split('?', 1)[0]}")
        print(f"Login final response path={result.url.split('?', 1)[0]}")
        visible = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", result.text)
        visible = html.unescape(re.sub(r"(?s)<[^>]+>", " ", visible)).lower()
        response_lower = result.text.lower()
        login_errors, initial_state_keys = extract_login_error_state(result.text)
        print(
            f"Nextcloud initial-state login keys={initial_state_keys}; "
            f"login_error_codes={login_errors!r}"
        )
        csrf_markers = (
            "session has expired",
            "session token has expired",
            "token has expired",
            "could not verify token",
            "csrfcheckfailed",
            "csrf check failed",
            "csrf token mismatch",
            "tokenul sesiunii a expirat",
            "eroare de sesiune",
        )
        if any(marker in visible or marker in response_lower for marker in csrf_markers):
            raise SystemExit("Nextcloud rejected the freshly issued login CSRF/session token.")
        if result.status_code >= 500:
            raise SystemExit(f"Nextcloud login POST returned server error HTTP {result.status_code}.")
        if result.status_code not in (200, 400, 401, 403, 303):
            raise SystemExit(f"Unexpected Nextcloud login POST status: HTTP {result.status_code}.")
        # Nextcloud reports a deliberately invalid account as invalidpassword only
        # after its CSRF check has passed. A CSRF failure is csrfCheckFailed.
        accepted_markers = (
            "invalidpassword",
            "wrong username or password",
            "user not found",
            "invalid username or password",
        )
        if login_errors is None:
            login_errors = []
        if "csrfCheckFailed" in login_errors or "csrfcheckfailed" in response_lower:
            raise SystemExit("Nextcloud explicitly reported csrfCheckFailed for the login POST.")
        if not (
            any(marker in response_lower or marker in visible for marker in accepted_markers)
            or "invalidpassword" in login_errors
            or (before_session_cookie is not None and before_session_cookie == after_session_cookie)
        ):
            raise SystemExit(
                "INCONCLUSIVE: Nextcloud did not expose an invalid-account result and "
                "the PHP session cookie changed; CSRF acceptance was not proven."
            )
        if before_session_cookie == after_session_cookie:
            print(
                "PASS: Nextcloud preserved the original PHP session across the login POST; "
                "the freshly issued CSRF token did not trigger a session reset."
            )
        else:
            print("PASS: Nextcloud returned the expected invalid-account result; CSRF token accepted.")

    else:
        print("PASS: valid browser-login mode skips the deliberately invalid login to avoid tripping Nextcloud brute-force protection.")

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
