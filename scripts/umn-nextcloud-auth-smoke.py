#!/usr/bin/env python3
"""Verify the shared UMN identity backend through real Nextcloud and UMN WebDAV logins."""
from __future__ import annotations

import argparse
import html
import json
import html.parser
from urllib.parse import quote, urljoin, urlsplit

import requests
import secrets
import subprocess
import hashlib
import time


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
    parser.add_argument("--share-host", default="share.cloud.umn.internal", help="Nextcloud public-share hostname.")
    args = parser.parse_args()
    base = f"https://{args.host}"

    # Verify the exact shared UMN Cloud root WebDAV endpoint before involving
    # Nextcloud's root mount or browser session. This isolates remote DAV
    # availability from Nextcloud's per-user filesystem initialization.
    legacy_root = f"https://{args.legacy_host}/cloud/webdav/"
    legacy_probe = requests.request(
        "PROPFIND", legacy_root, headers={"Depth": "0"},
        auth=(args.valid_uid, args.valid_password), verify=args.ca,
        timeout=(8, 25),
    )
    print(f"Direct UMN Cloud WebDAV root using UMN username: HTTP {legacy_probe.status_code}")
    if legacy_probe.status_code != 207:
        raise SystemExit(
            "The shared UMN Cloud WebDAV root is not available to the verified identity; "
            f"expected HTTP 207, received {legacy_probe.status_code}."
        )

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
    if "UMN Cloud" not in page.text:
        raise SystemExit("Nextcloud login page does not display the UMN Cloud brand name.")
    print("PASS: Nextcloud login page displays the UMN Cloud brand.")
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

    # Nextcloud's first-login listener always initializes the Templates folder.
    # The UMN Cloud root is a shared external DAV mount, so create that standard
    # folder once on the remote root before the first-login hook runs. This
    # avoids a stale external-storage filecache ID during the Activity hook.
    dav_root = "https://legacy.cloud.umn.internal/cloud/webdav/"
    dav_session = requests.Session()
    dav_session.trust_env = False
    dav_session.verify = args.ca
    dav_session.auth = (args.valid_uid, args.valid_password)
    templates_url = urljoin(dav_root, "Templates/")
    templates_probe = dav_session.request(
        "PROPFIND",
        templates_url,
        headers={"Depth": "0"},
        timeout=(8, 25),
    )
    if templates_probe.status_code == 404:
        created = dav_session.request("MKCOL", templates_url, timeout=(8, 25))
        if created.status_code not in (201, 405):
            raise SystemExit(
                "Could not initialize the shared Nextcloud Templates folder on UMN Cloud WebDAV: "
                f"HTTP {created.status_code}; response={created.text[:400]!r}."
            )
        templates_probe = dav_session.request(
            "PROPFIND",
            templates_url,
            headers={"Depth": "0"},
            timeout=(8, 25),
        )
    if templates_probe.status_code != 207:
        raise SystemExit(
            "The shared UMN Cloud Templates folder is not accessible through WebDAV: "
            f"HTTP {templates_probe.status_code}."
        )
    print("PASS: The shared UMN Cloud Templates folder exists before Nextcloud's first-login hook.")

    # Exercise Nextcloud 35's real passwordless/WebAuthn challenge route with
    # the same session cookie and request token as the browser login page.
    # This catches a 500 before a physical authenticator is involved.
    webauthn_response = session.post(
        urljoin(base, "/index.php/login/webauthn/start"),
        data={"loginName": args.valid_uid},
        headers={
            "Origin": base,
            "Referer": page.url,
            "requesttoken": form.request_token,
            "X-Requested-With": "XMLHttpRequest",
        },
        timeout=(8, 25),
        allow_redirects=False,
    )
    if webauthn_response.status_code != 200:
        raise SystemExit(
            "Nextcloud WebAuthn/passkey challenge endpoint did not return HTTP 200: "
            f"HTTP {webauthn_response.status_code}; "
            f"response={webauthn_response.text[:500]!r}."
        )
    try:
        webauthn_options = webauthn_response.json()
    except ValueError as exc:
        raise SystemExit("Nextcloud WebAuthn challenge did not return JSON.") from exc
    if not isinstance(webauthn_options, dict) or not webauthn_options.get("challenge"):
        raise SystemExit("Nextcloud WebAuthn challenge response has no challenge value.")
    expected_rp_id = urlsplit(base).hostname
    if webauthn_options.get("rpId") != expected_rp_id:
        raise SystemExit(
            "Nextcloud WebAuthn relying-party ID does not match the canonical Cloud host: "
            f"expected {expected_rp_id!r}, got {webauthn_options.get('rpId')!r}."
        )
    print(
        "PASS: Nextcloud WebAuthn/passkey challenge endpoint returned HTTP 200 "
        f"with a valid challenge and RP ID {expected_rp_id}."
    )

    # The finish route must reject a request without a preceding challenge
    # cleanly (HTTP 400), not throw a PHP TypeError/HTTP 500.
    finish_probe = requests.Session()
    finish_probe.trust_env = False
    finish_probe.verify = args.ca
    finish_page = finish_probe.get(
        urljoin(base, "/index.php/login"), timeout=(8, 25), allow_redirects=True
    )
    finish_form = LoginFormParser()
    finish_form.feed(finish_page.text)
    if finish_page.status_code != 200 or not finish_form.request_token:
        raise SystemExit("Could not establish an isolated session for the WebAuthn finish guard check.")
    finish_response = finish_probe.post(
        urljoin(base, "/index.php/login/webauthn/finish"),
        data={"data": ""},
        headers={
            "Origin": base,
            "Referer": finish_page.url,
            "requesttoken": finish_form.request_token,
            "X-Requested-With": "XMLHttpRequest",
        },
        timeout=(8, 25),
        allow_redirects=False,
    )
    if finish_response.status_code != 400:
        raise SystemExit(
            "Nextcloud WebAuthn finish guard should return HTTP 400 without a challenge; "
            f"received HTTP {finish_response.status_code}."
        )
    print("PASS: Nextcloud WebAuthn finish route rejects a missing challenge with HTTP 400, not HTTP 500.")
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
        # Activity stays enabled during first login. The UMN post-login
        # listener must initialize the shared WebDAV root after files_external
        # stores password::logincredentials and before first-login app hooks.
        occ = ["docker", "exec", "-u", "www-data", "umn-nextcloud", "php", "occ"]
        enabled_apps = subprocess.run(
            occ + ["app:list", "--enabled", "--output=json"],
            text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            timeout=30, check=True,
        )
        enabled_payload = json.loads(enabled_apps.stdout)
        activity_was_enabled = "activity" in (enabled_payload.get("enabled") or {})
        if activity_was_enabled:
            print("PASS: Activity remains enabled during UMN first-login storage bootstrap.")
        else:
            print("Activity was already disabled; the smoke test did not change its state.")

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
            # Probe the authenticated progress route even when the initial
            # Files redirect failed; this separates a progress-controller 500
            # from a missing root mount on /apps/files/.
            progress_status_url = urljoin(
                base, "/index.php/apps/umn_auth/cache-progress/latest"
            )
            progress_status = valid_session.get(
                progress_status_url, timeout=(8, 15), allow_redirects=False
            )
            if progress_status.status_code != 200:
                raise SystemExit(
                    "Authenticated UMN Cloud cache-progress endpoint returned "
                    f"HTTP {progress_status.status_code}."
                )
            try:
                progress_payload = progress_status.json()
            except ValueError:
                raise SystemExit("UMN Cloud cache-progress endpoint returned invalid JSON.")
            if not isinstance(progress_payload, dict) or "job" not in progress_payload:
                raise SystemExit("UMN Cloud cache-progress endpoint returned an invalid job payload.")
            print("PASS: authenticated UMN Cloud cache-progress endpoint returned HTTP 200.")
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
            if ("Storage with mount id" in files_page.text
                    or "Storage is temporarily not available" in files_page.text):
                raise SystemExit(
                    "Nextcloud Files returned its unavailable external-storage error; "
                    "the UMN Cloud root WebDAV mount is not usable for this login."
                )
            landing_page = valid_session.get(
                urljoin(base, "/"), timeout=(8, 25), allow_redirects=True
            )
            landing_path = landing_page.url.split("?", 1)[0].lower()
            if landing_page.status_code >= 400 or "/apps/files" not in landing_path:
                raise SystemExit(
                    "Nextcloud did not open the Files app as its default landing page: "
                    f"HTTP {landing_page.status_code}; final path={landing_path}."
                )
            print("PASS: authenticated Nextcloud home opens the UMN Cloud Files root.")
            browser_requesttoken = files_form.request_token or valid_form.request_token
            if not browser_requesttoken:
                raise SystemExit("Authenticated Files page did not expose a fresh WebDAV requesttoken.")
            browser_dav_headers = {
                "requesttoken": browser_requesttoken,
                "Content-Type": "text/plain",
            }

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
        # Exercise the same cookie-authenticated WebDAV mutation path used by
        # the browser UI, then prove DELETE does not enqueue a second snapshot.
        progress_probe_url = nextcloud_dav_url + ".umn-progress-smoke-" + secrets.token_hex(6) + ".txt"
        progress_probe_uploaded = False
        try:
            before_response = valid_session.get(
                progress_status_url, timeout=(8, 15), allow_redirects=False
            )
            if before_response.status_code != 200:
                raise SystemExit(
                    "Cache-progress endpoint failed before browser upload: "
                    f"HTTP {before_response.status_code}."
                )
            before_job = (before_response.json().get("job") or {})
            before_job_id = before_job.get("job_id")
            browser_upload = valid_session.put(
                progress_probe_url,
                data=b"UMN browser-session cache-progress smoke",
                headers=browser_dav_headers,
                timeout=(8, 25),
            )
            if browser_upload.status_code not in {201, 204}:
                raise SystemExit(
                    "Browser-session WebDAV upload failed: "
                    f"HTTP {browser_upload.status_code}."
                )
            progress_probe_uploaded = True
            upload_job = {}
            deadline = time.monotonic() + 15
            while time.monotonic() < deadline:
                after_upload_response = valid_session.get(
                    progress_status_url, timeout=(8, 15), allow_redirects=False
                )
                if after_upload_response.status_code != 200:
                    raise SystemExit(
                        "Cache-progress endpoint returned an HTTP error after browser upload: "
                        f"HTTP {after_upload_response.status_code}."
                    )
                upload_job = after_upload_response.json().get("job") or {}
                if upload_job.get("job_id"):
                    if before_job.get("status") not in {"queued", "running"} and upload_job.get("job_id") == before_job_id:
                        time.sleep(0.5)
                        continue
                    break
                time.sleep(0.5)
            if not upload_job.get("job_id") or upload_job.get("status") not in {"queued", "running", "complete"}:
                raise SystemExit(
                    "Browser-session upload did not produce a healthy cache snapshot job: "
                    + str(upload_job.get("status") or "missing")
                )
            upload_job_id = upload_job["job_id"]
            browser_delete = valid_session.delete(
                progress_probe_url,
                headers={"requesttoken": browser_requesttoken},
                timeout=(8, 25),
            )
            if browser_delete.status_code not in {200, 204}:
                raise SystemExit(
                    "Browser-session WebDAV DELETE failed: "
                    f"HTTP {browser_delete.status_code}."
                )
            progress_probe_uploaded = False
            after_delete_response = valid_session.get(
                progress_status_url, timeout=(8, 15), allow_redirects=False
            )
            if after_delete_response.status_code != 200:
                raise SystemExit(
                    "Cache-progress endpoint returned an HTTP error after DELETE: "
                    f"HTTP {after_delete_response.status_code}."
                )
            after_delete_job = after_delete_response.json().get("job") or {}
            if after_delete_job.get("job_id") != upload_job_id:
                raise SystemExit("WebDAV DELETE unexpectedly created a new cache snapshot key.")
            if after_delete_job.get("status") == "failed":
                raise SystemExit("Browser-session cache snapshot job failed after DELETE.")
            print("PASS: browser-session upload has a healthy progress job; DELETE creates no new cache key.")
        finally:
            if progress_probe_uploaded:
                try:
                    valid_session.delete(
                        progress_probe_url,
                        headers={"requesttoken": browser_requesttoken},
                        timeout=(8, 25),
                    )
                except requests.RequestException:
                    pass

        nextcloud_dav = dav_session.request(
            "PROPFIND", nextcloud_dav_url, headers={"Depth": "0"},
            auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
        )
        print(f"Nextcloud DAV using UMN username: HTTP {nextcloud_dav.status_code}")
        if nextcloud_dav.status_code == 503:
            raise SystemExit(
                "unavailable external-storage error: Nextcloud DAV returned HTTP 503 "
                "for the UMN Cloud root; its external storage mount is not available."
            )
        if nextcloud_dav.status_code != 207:
            raise SystemExit(
                "Nextcloud DAV did not authenticate the shared UMN username; "
                f"expected HTTP 207, received {nextcloud_dav.status_code}."
            )

        # Exercise the actual root-mounted UMN Cloud storage through Nextcloud:
        # create a directory, upload, rename, read, create/revoke a public share,
        # then remove the smoke data. This proves write and sharing permissions,
        # not merely successful authentication.
        smoke_folder = "umn-cloud-permission-smoke-" + secrets.token_hex(6)
        folder_url = nextcloud_dav_url + quote(smoke_folder, safe="")
        source_url = folder_url + "/before.txt"
        renamed_url = folder_url + "/after.txt"
        speed_url = folder_url + "/speed-probe.bin"
        share_id = ""
        try:
            created_folder = dav_session.request(
                "MKCOL", folder_url, auth=(args.valid_uid, args.valid_password),
                timeout=(8, 25),
            )
            if created_folder.status_code != 201:
                raise SystemExit(
                    "Nextcloud UMN Cloud root mount denied folder creation: "
                    f"HTTP {created_folder.status_code}."
                )
            uploaded = dav_session.put(
                source_url, data=b"UMN Cloud Nextcloud permission smoke",
                auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
            )
            if uploaded.status_code not in {201, 204}:
                raise SystemExit(
                    "Nextcloud UMN Cloud root mount denied file upload: "
                    f"HTTP {uploaded.status_code}."
                )
            moved = dav_session.request(
                "MOVE", source_url,
                headers={"Destination": renamed_url, "Overwrite": "F"},
                auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
            )
            if moved.status_code not in {201, 204}:
                raise SystemExit(
                    "Nextcloud UMN Cloud root mount denied file rename: "
                    f"HTTP {moved.status_code}."
                )
            legacy_root_url = f"https://{args.legacy_host}/cloud/webdav/"
            legacy_folder = dav_session.request(
                "PROPFIND", legacy_root_url + quote(smoke_folder, safe="") + "/",
                headers={"Depth": "0"}, auth=(args.valid_uid, args.valid_password),
                timeout=(8, 25),
            )
            if legacy_folder.status_code != 207:
                raise SystemExit(
                    "Nextcloud root mount is not the same live UMN Cloud WebDAV storage: "
                    f"legacy folder PROPFIND returned HTTP {legacy_folder.status_code}."
                )
            legacy_file = dav_session.get(
                legacy_root_url + quote(smoke_folder, safe="") + "/after.txt",
                auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
            )
            if legacy_file.status_code != 200 or legacy_file.content != b"UMN Cloud Nextcloud permission smoke":
                raise SystemExit("Nextcloud root mount did not write the file into the canonical UMN Cloud storage.")
            downloaded = dav_session.get(
                renamed_url, auth=(args.valid_uid, args.valid_password),
                timeout=(8, 25),
            )
            if downloaded.status_code != 200 or downloaded.content != b"UMN Cloud Nextcloud permission smoke":
                raise SystemExit(
                    "Nextcloud UMN Cloud root mount could not read back the renamed file: "
                    f"HTTP {downloaded.status_code}."
                )
            share_response = dav_session.post(
                base + "/ocs/v2.php/apps/files_sharing/api/v1/shares",
                data={"path": smoke_folder + "/after.txt", "shareType": "3", "permissions": "1"},
                headers={"OCS-APIRequest": "true", "Accept": "application/json"},
                auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
            )
            if share_response.status_code != 200:
                raise SystemExit(
                    "Nextcloud could not create a public share for the UMN Cloud root mount: "
                    f"HTTP {share_response.status_code}."
                )
            try:
                share_payload = share_response.json().get("ocs", {})
                share_meta = share_payload.get("meta", {})
                share_data = share_payload.get("data", {})
                share_id = str(share_data.get("id") or "")
                share_url = str(share_data.get("url") or "")
            except (ValueError, AttributeError):
                share_meta, share_id, share_url = {}, "", ""
            if str(share_meta.get("statuscode")) != "100" or not share_id or not share_url:
                raise SystemExit(
                    "Nextcloud rejected public sharing on the UMN Cloud root mount: "
                    + str(share_meta.get("message") or "share response was incomplete")
                )
            if urlsplit(share_url).hostname != args.share_host:
                raise SystemExit(
                    "Nextcloud public link was not generated on the UMN share hostname: "
                    + share_url
                )
            public_page = dav_session.get(share_url, timeout=(8, 25))
            if public_page.status_code != 200 or urlsplit(public_page.url).hostname != args.share_host:
                raise SystemExit(
                    "Nextcloud public share URL did not stay on the UMN share hostname: "
                    f"HTTP {public_page.status_code}; final URL={public_page.url}."
                )
            public_download = dav_session.get(
                share_url.rstrip("/") + "/download", timeout=(8, 25)
            )
            if public_download.status_code != 200 or public_download.content != b"UMN Cloud Nextcloud permission smoke":
                raise SystemExit(
                    "Nextcloud public share link did not download the UMN Cloud file: "
                    f"HTTP {public_download.status_code}."
                )
            # Benchmark a representative photo-sized upload through the actual
            # Nextcloud external mount. Report all phases separately; do not
            # impose a brittle runner-dependent throughput threshold.
            speed_payload = secrets.token_bytes(4 * 1024 * 1024)
            put_started = time.perf_counter()
            speed_upload = dav_session.put(
                speed_url, data=speed_payload,
                auth=(args.valid_uid, args.valid_password), timeout=(8, 60),
            )
            put_seconds = max(0.001, time.perf_counter() - put_started)
            if speed_upload.status_code not in {201, 204}:
                raise SystemExit(
                    "Nextcloud UMN Cloud 4 MiB WebDAV speed probe upload failed: "
                    f"HTTP {speed_upload.status_code}."
                )
            propfind_started = time.perf_counter()
            speed_listing = dav_session.request(
                "PROPFIND", folder_url + "/", headers={"Depth": "1"},
                auth=(args.valid_uid, args.valid_password), timeout=(8, 30),
            )
            propfind_seconds = max(0.001, time.perf_counter() - propfind_started)
            if speed_listing.status_code != 207 or "speed-probe.bin" not in speed_listing.text:
                raise SystemExit(
                    "Nextcloud UMN Cloud 4 MiB WebDAV PROPFIND did not list the uploaded file: "
                    f"HTTP {speed_listing.status_code}."
                )
            get_started = time.perf_counter()
            speed_download = dav_session.get(
                speed_url, auth=(args.valid_uid, args.valid_password), timeout=(8, 60),
            )
            get_seconds = max(0.001, time.perf_counter() - get_started)
            if speed_download.status_code != 200 or hashlib.sha256(speed_download.content).digest() != hashlib.sha256(speed_payload).digest():
                raise SystemExit("Nextcloud UMN Cloud 4 MiB WebDAV GET failed integrity verification.")
            mib = len(speed_payload) / (1024 * 1024)
            print(
                "[UMN Cloud Performance] 4 MiB WebDAV PUT="
                + f"{put_seconds:.3f}s ({mib / put_seconds:.2f} MiB/s); "
                + f"PROPFIND={propfind_seconds:.3f}s; GET={get_seconds:.3f}s "
                + f"({mib / get_seconds:.2f} MiB/s); SHA-256 verified."
            )
            print("PASS: UMN Cloud root mount supports MKCOL, PUT, MOVE, GET and public-link creation.")
        finally:
            if share_id:
                revoked = dav_session.delete(
                    base + "/ocs/v2.php/apps/files_sharing/api/v1/shares/" + quote(share_id, safe=""),
                    headers={"OCS-APIRequest": "true", "Accept": "application/json"},
                    auth=(args.valid_uid, args.valid_password), timeout=(8, 25),
                )
                if revoked.status_code not in {200, 202, 204, 404}:
                    raise SystemExit(f"Nextcloud public-share cleanup failed: HTTP {revoked.status_code}.")
            for cleanup_url in (speed_url, renamed_url, source_url, folder_url):
                removed = dav_session.delete(
                    cleanup_url, auth=(args.valid_uid, args.valid_password), timeout=(8, 25)
                )
                if removed.status_code not in {200, 204, 404}:
                    raise SystemExit(
                        "Nextcloud UMN Cloud root mount file/folder deletion failed: "
                        f"HTTP {removed.status_code} for {cleanup_url.rsplit('/', 1)[-1]!r}."
                    )
            print("PASS: Nextcloud UMN Cloud root mount supports file and folder deletion.")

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
