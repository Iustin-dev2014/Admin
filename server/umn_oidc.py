#!/usr/bin/env python3
"""UMN Cloud's first-party OpenID Connect provider for trusted UMN applications.

The provider uses the existing UMN Cloud accounts table as its sole identity
store. It implements Authorization Code + PKCE (S256), RS256 ID/access tokens,
JWKS and UserInfo. It intentionally exposes one pre-registered client only.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
from urllib.parse import urlencode, urlsplit
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import abort, jsonify, redirect, render_template_string, request, Response

OIDC_HOST = "api.umn.internal"
OIDC_ISSUER = "https://api.umn.internal/nextcloud/openid"
OIDC_CLIENT_ID = "umn-nextcloud"
OIDC_REDIRECT_URI = "https://cloud.umn.internal/apps/user_oidc/code"
OIDC_AUTH_CODE_TTL = 180
OIDC_ACCESS_TOKEN_TTL = 300
OIDC_ID_TOKEN_TTL = 300
OIDC_IDENTITY_SESSION_TTL = 24 * 60 * 60
OIDC_REFRESH_TOKEN_TTL = 30 * 24 * 60 * 60
OIDC_KEY_LOCK = threading.RLock()
OIDC_KEY_CACHE = {}

def ensure_oidc_schema(conn):
    conn.executescript("""
    CREATE TABLE IF NOT EXISTS oidc_signing_keys (
        key_id TEXT PRIMARY KEY,
        encrypted_private_key BLOB NOT NULL,
        created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS oidc_auth_requests (
        request_hash BLOB PRIMARY KEY,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        state TEXT NOT NULL,
        nonce TEXT NOT NULL,
        scope TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        csrf_hash BLOB NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS oidc_authorization_codes (
        code_hash BLOB PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
        session_version INTEGER NOT NULL DEFAULT 1,
        client_id TEXT NOT NULL,
        redirect_uri TEXT NOT NULL,
        nonce TEXT NOT NULL,
        scope TEXT NOT NULL,
        code_challenge TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        consumed_at INTEGER
    );
    CREATE TABLE IF NOT EXISTS oidc_refresh_tokens (
        token_hash BLOB PRIMARY KEY,
        user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
        client_id TEXT NOT NULL,
        scope TEXT NOT NULL,
        session_version INTEGER NOT NULL,
        auth_time INTEGER NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        revoked_at INTEGER
    );
    CREATE INDEX IF NOT EXISTS idx_oidc_auth_expiry ON oidc_auth_requests(expires_at);
    CREATE INDEX IF NOT EXISTS idx_oidc_code_expiry ON oidc_authorization_codes(expires_at);
    CREATE INDEX IF NOT EXISTS idx_oidc_refresh_expiry ON oidc_refresh_tokens(expires_at);
    """)
    code_columns = {row["name"] for row in conn.execute("PRAGMA table_info(oidc_authorization_codes)")}
    if "session_version" not in code_columns:
        conn.execute("ALTER TABLE oidc_authorization_codes ADD COLUMN session_version INTEGER NOT NULL DEFAULT 1")
    refresh_columns = {row["name"] for row in conn.execute("PRAGMA table_info(oidc_refresh_tokens)")}
    if "auth_time" not in refresh_columns:
        conn.execute("ALTER TABLE oidc_refresh_tokens ADD COLUMN auth_time INTEGER NOT NULL DEFAULT 0")
        conn.execute("UPDATE oidc_refresh_tokens SET auth_time=created_at WHERE auth_time=0")

def _b64url(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")

def _client_secret(pepper) -> str:
    return hmac.new(pepper(), b"UMN-OIDC-NEXTCLOUD-CLIENT-SECRET-v1", hashlib.sha256).hexdigest()

def _key_for_db(db, pepper):
    db_callable = getattr(db, "__wrapped__", db)
    db_path = getattr(db_callable, "__globals__", {}).get("DB_PATH", "umn-cloud-db")
    cache_key = str(db_path) + ":" + hashlib.sha256(pepper()).hexdigest()
    with OIDC_KEY_LOCK:
        cached = OIDC_KEY_CACHE.get(cache_key)
        if cached:
            return cached
        with db() as conn:
            row = conn.execute(
                "SELECT key_id,encrypted_private_key FROM oidc_signing_keys ORDER BY created_at DESC LIMIT 1"
            ).fetchone()
        if row:
            key_id = str(row["key_id"])
            envelope = bytes(row["encrypted_private_key"])
            if len(envelope) < 13:
                raise RuntimeError("Stored UMN OIDC signing-key envelope is corrupt.")
            nonce, ciphertext = envelope[:12], envelope[12:]
            private_pem = AESGCM(pepper()).decrypt(
                nonce, ciphertext, ("UMN-OIDC-SIGNING-KEY-v1:" + key_id).encode("ascii")
            )
            private_key = serialization.load_pem_private_key(private_pem, password=None)
        else:
            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            private_pem = private_key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            public_der = private_key.public_key().public_bytes(
                serialization.Encoding.DER,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            key_id = hashlib.sha256(public_der).hexdigest()[:24]
            nonce = secrets.token_bytes(12)
            ciphertext = AESGCM(pepper()).encrypt(
                nonce, private_pem, ("UMN-OIDC-SIGNING-KEY-v1:" + key_id).encode("ascii")
            )
            with db() as conn:
                conn.execute(
                    "INSERT OR IGNORE INTO oidc_signing_keys(key_id,encrypted_private_key,created_at) VALUES(?,?,strftime('%s','now'))",
                    (key_id, nonce + ciphertext),
                )
                row = conn.execute(
                    "SELECT key_id,encrypted_private_key FROM oidc_signing_keys ORDER BY created_at DESC LIMIT 1"
                ).fetchone()
            if str(row["key_id"]) != key_id:
                key_id = str(row["key_id"])
                envelope = bytes(row["encrypted_private_key"])
                private_pem = AESGCM(pepper()).decrypt(
                    envelope[:12], envelope[12:],
                    ("UMN-OIDC-SIGNING-KEY-v1:" + key_id).encode("ascii"),
                )
                private_key = serialization.load_pem_private_key(private_pem, password=None)
        result = (key_id, private_key)
        OIDC_KEY_CACHE[cache_key] = result
        return result

def _public_key_jwk(public_key, key_id):
    numbers = public_key.public_numbers()
    return {
        "kty": "RSA", "use": "sig", "alg": "RS256", "kid": key_id,
        "n": _b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": _b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }

def _valid_nextcloud_redirect_uri(value: str) -> bool:
    """Accept only the UMN Nextcloud OIDC callback on its canonical HTTPS host."""
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except (TypeError, ValueError):
        return False
    return (
        parsed.scheme == "https"
        and parsed.hostname == "cloud.umn.internal"
        and port in (None, 443, 8443)
        and parsed.path in ("/apps/user_oidc/code", "/index.php/apps/user_oidc/code")
        and not parsed.username
        and not parsed.password
        and not parsed.query
        and not parsed.fragment
    )

def _no_store(response):
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response

def _oauth_error(error, status=400):
    return _no_store((jsonify(error=error), status)[0]), status

def _request_hash(token, token_digest):
    return token_digest(token)

def _identity_session_serializer(pepper):
    secret = hashlib.sha256(b"UMN-IDENTITY-SESSION-KEY-v1\0" + pepper()).hexdigest()
    return URLSafeTimedSerializer(
        secret, salt="umn-identity-session-v1",
        signer_kwargs={"digest_method": hashlib.sha256},
    )

def _identity_session_user(db, now, pepper):
    token = str(request.cookies.get("umn_identity_session", ""))
    if not token:
        return None
    try:
        payload = _identity_session_serializer(pepper).loads(
            token, max_age=OIDC_IDENTITY_SESSION_TTL
        )
    except (BadSignature, SignatureExpired):
        return None
    if not isinstance(payload, dict) or not payload.get("user_id"):
        return None
    with db() as conn:
        account = conn.execute(
            "SELECT user_id,username,email,status,session_version FROM accounts WHERE user_id=?",
            (str(payload["user_id"]),),
        ).fetchone()
    if (not account or account["status"] != "active"
            or int(account["session_version"]) != int(payload.get("session_version", 0))):
        return None
    return account

def _login_page(request_id, csrf, error=""):
    page = """
    <!doctype html><html lang="ro"><head><meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>UMN Identity · Autentificare</title>
    <style>
    *{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;
    padding:24px;background:#08111f;color:#eaf3ff;font:16px Arial,sans-serif}
    main{width:min(440px,100%);padding:32px;background:#12213a;border:1px solid #2b4567;
    border-radius:20px;box-shadow:0 24px 70px #0006}h1{margin:0 0 8px;font-size:26px}
    p{color:#b5c7df;line-height:1.55}label{display:block;margin:18px 0 7px;font-size:14px}
    input{width:100%;padding:13px;border-radius:10px;border:1px solid #49617e;background:#081426;color:white}
    button{width:100%;margin-top:24px;padding:14px;border:0;border-radius:10px;background:#65dccc;
    color:#071321;font-weight:700;font-size:15px;cursor:pointer}.error{color:#ffb4b4}
    .brand{font-size:12px;letter-spacing:4px;color:#65e8d8;font-weight:bold;margin-bottom:22px}
    </style></head><body><main><div class="brand">UMN · IDENTITY</div>
    <h1>Autentificare UMN</h1><p>Folosește contul tău UMN existent. Nu se creează un cont separat pentru Nextcloud.</p>
    {% if error %}<p class="error" role="alert">{{ error }}</p>{% endif %}
    <form method="post" action="/nextcloud/openid/login" autocomplete="on">
    <input type="hidden" name="request_id" value="{{ request_id }}">
    <input type="hidden" name="csrf" value="{{ csrf }}">
    <label for="identity">Nume de utilizator sau email UMN</label>
    <input id="identity" name="identity" autocomplete="username" required autofocus>
    <label for="password">Parolă</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Continuă către UMN Cloud</button></form>
    </main></body></html>
    """
    return _no_store(Response(render_template_string(
        page, request_id=request_id, csrf=csrf, error=error
    ), content_type="text/html; charset=utf-8"))

def register_oidc_routes(bp, *, db, now, pepper, hash_password, token_digest):
    """Register the private UMN OIDC issuer routes on the UMN Cloud blueprint."""
    ensure = lambda: _key_for_db(db, pepper)

    def issue_authorization_code(request_digest, account, csrf=None, ip_hash=None):
        stamp = now()
        code = secrets.token_urlsafe(40)
        with db() as conn:
            auth_request = conn.execute(
                "SELECT * FROM oidc_auth_requests WHERE request_hash=? AND consumed_at IS NULL AND expires_at>=?",
                (request_digest, stamp),
            ).fetchone()
            if not auth_request:
                return None
            if csrf is not None and not hmac.compare_digest(
                bytes(auth_request["csrf_hash"]), _request_hash(csrf, token_digest)
            ):
                return None
            current_account = conn.execute(
                "SELECT status,session_version FROM accounts WHERE user_id=?",
                (account["user_id"],),
            ).fetchone()
            if (not current_account or current_account["status"] != "active"
                    or int(current_account["session_version"]) != int(account["session_version"])):
                return None
            conn.execute(
                "INSERT INTO oidc_authorization_codes(code_hash,user_id,session_version,client_id,redirect_uri,nonce,scope,code_challenge,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (_request_hash(code, token_digest), account["user_id"], int(account["session_version"]),
                 auth_request["client_id"], auth_request["redirect_uri"], auth_request["nonce"],
                 auth_request["scope"], auth_request["code_challenge"], stamp + OIDC_AUTH_CODE_TTL),
            )
            conn.execute(
                "UPDATE oidc_auth_requests SET consumed_at=? WHERE request_hash=? AND consumed_at IS NULL",
                (stamp, request_digest),
            )
            conn.execute("UPDATE accounts SET last_login_at=? WHERE user_id=?", (stamp, account["user_id"]))
            if ip_hash:
                conn.execute("DELETE FROM login_attempts WHERE ip_hash=?", (ip_hash,))
            conn.execute(
                "INSERT INTO audit(user_id,action,detail,created_at) VALUES(?,?,?,?)",
                (account["user_id"], "oidc_login", "UMN Identity OIDC authentication", stamp),
            )
        separator = "&" if "?" in auth_request["redirect_uri"] else "?"
        return redirect(
            auth_request["redirect_uri"] + separator + urlencode({"code": code, "state": auth_request["state"]}),
            code=303,
        )

    @bp.after_request
    def oidc_headers(response):
        if request.path.startswith("/nextcloud/openid/"):
            return _no_store(response)
        return response

    @bp.get("/nextcloud/openid/.well-known/openid-configuration")
    def oidc_discovery():
        # Discovery metadata is static and must not depend on database/key initialization.
        # Signing-key availability is checked by JWKS and token-signing endpoints.
        return _no_store(jsonify({
            "issuer": OIDC_ISSUER,
            "authorization_endpoint": OIDC_ISSUER + "/authorize",
            "token_endpoint": OIDC_ISSUER + "/token",
            "userinfo_endpoint": OIDC_ISSUER + "/userinfo",
            "jwks_uri": OIDC_ISSUER + "/jwks",
            "end_session_endpoint": OIDC_ISSUER + "/logout",
            "response_types_supported": ["code"],
            "response_modes_supported": ["query"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["RS256"],
            "scopes_supported": ["openid", "profile", "email", "cloud"],
            "claims_supported": [
                "sub", "iss", "aud", "exp", "iat", "auth_time", "nonce",
                "preferred_username", "name", "email", "email_verified",
            ],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post"],
            "code_challenge_methods_supported": ["S256"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
        }))

    @bp.get("/nextcloud/openid/jwks")
    def oidc_jwks():
        key_id, private_key = ensure()
        return jsonify({"keys": [_public_key_jwk(private_key.public_key(), key_id)]})

    @bp.get("/nextcloud/openid/authorize")
    def oidc_authorize():
        args = request.args
        client_id = str(args.get("client_id", ""))
        redirect_uri = str(args.get("redirect_uri", ""))
        state = str(args.get("state", ""))
        nonce = str(args.get("nonce", ""))
        scope = str(args.get("scope", ""))
        challenge = str(args.get("code_challenge", ""))
        if client_id != OIDC_CLIENT_ID:
            return _oauth_error("unauthorized_client", 401)
        if not _valid_nextcloud_redirect_uri(redirect_uri):
            return _oauth_error("invalid_request", 400)
        if args.get("response_type") != "code" or "openid" not in scope.split():
            return _oauth_error("unsupported_response_type", 400)
        if not state or len(state) > 512 or not nonce or len(nonce) > 512:
            return _oauth_error("invalid_request", 400)
        if args.get("code_challenge_method") != "S256" or not re.fullmatch(r"[A-Za-z0-9_-]{43,128}", challenge):
            return _oauth_error("invalid_request", 400)
        requested_scopes = set(scope.split())
        if not requested_scopes.issubset({"openid", "profile", "email", "cloud"}):
            return _oauth_error("invalid_scope", 400)
        request_id = secrets.token_urlsafe(32)
        csrf = secrets.token_urlsafe(32)
        request_digest = _request_hash(request_id, token_digest)
        with db() as conn:
            conn.execute("DELETE FROM oidc_auth_requests WHERE expires_at<? OR consumed_at IS NOT NULL", (now(),))
            conn.execute("DELETE FROM oidc_authorization_codes WHERE expires_at<? OR consumed_at IS NOT NULL", (now(),))
            conn.execute(
                "INSERT INTO oidc_auth_requests(request_hash,client_id,redirect_uri,state,nonce,scope,code_challenge,csrf_hash,expires_at) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (request_digest, client_id, redirect_uri, state, nonce,
                 " ".join(sorted(requested_scopes)), challenge,
                 _request_hash(csrf, token_digest), now() + 600),
            )
        existing_account = _identity_session_user(db, now, pepper)
        if existing_account:
            sso_response = issue_authorization_code(request_digest, existing_account)
            if sso_response is not None:
                return sso_response
        return redirect("/nextcloud/openid/login?request_id=" + request_id, code=303)

    @bp.get("/nextcloud/openid/login")
    def oidc_login_page():
        request_id = str(request.args.get("request_id", ""))
        if not request_id or len(request_id) > 128:
            abort(400)
        with db() as conn:
            row = conn.execute(
                "SELECT expires_at,consumed_at FROM oidc_auth_requests WHERE request_hash=?",
                (_request_hash(request_id, token_digest),),
            ).fetchone()
            if not row or row["consumed_at"] is not None or int(row["expires_at"]) < now():
                abort(410)
            csrf = secrets.token_urlsafe(32)
            conn.execute(
                "UPDATE oidc_auth_requests SET csrf_hash=? WHERE request_hash=? AND consumed_at IS NULL",
                (_request_hash(csrf, token_digest), _request_hash(request_id, token_digest)),
            )
        return _login_page(request_id, csrf)

    @bp.post("/nextcloud/openid/login")
    def oidc_login_submit():
        request_id = str(request.form.get("request_id", ""))
        csrf = str(request.form.get("csrf", ""))
        identity = str(request.form.get("identity", "")).strip()
        password = str(request.form.get("password", ""))
        if not request_id or len(request_id) > 128 or not csrf or len(password) > 256 or len(identity) > 256:
            abort(400)
        request_digest = _request_hash(request_id, token_digest)
        with db() as conn:
            auth_request = conn.execute(
                "SELECT * FROM oidc_auth_requests WHERE request_hash=? AND consumed_at IS NULL AND expires_at>=?",
                (request_digest, now()),
            ).fetchone()
        if not auth_request or not hmac.compare_digest(
            bytes(auth_request["csrf_hash"]), _request_hash(csrf, token_digest)
        ):
            return _login_page(request_id, csrf, "Cererea de autentificare a expirat. Reîncarcă pagina și încearcă din nou."), 400

        ip_hash = hmac.new(pepper(), str(request.remote_addr or "").encode(), hashlib.sha256).hexdigest()
        with db() as conn:
            recent = int(conn.execute(
                "SELECT COUNT(*) AS n FROM login_attempts WHERE ip_hash=? AND created_at>=?",
                (ip_hash, now() - 900),
            ).fetchone()["n"])
            account = conn.execute(
                "SELECT user_id,username,email,password_salt,password_hash,status,session_version "
                "FROM accounts WHERE (username=? COLLATE NOCASE OR email=? COLLATE NOCASE) LIMIT 1",
                (identity, identity),
            ).fetchone() if recent < 10 else None
        salt = bytes(account["password_salt"]) if account else b"umn-oidc-dummy!"
        expected = bytes(account["password_hash"]) if account else hash_password("dummy-password-not-valid", salt)
        supplied = hash_password(password, salt)
        if recent >= 10 or not account or account["status"] != "active" or not hmac.compare_digest(expected, supplied):
            with db() as conn:
                conn.execute("INSERT INTO login_attempts(ip_hash,created_at) VALUES(?,?)", (ip_hash, now()))
                conn.execute("DELETE FROM login_attempts WHERE created_at<?", (now() - 86400,))
            return _login_page(request_id, csrf, "Numele de utilizator sau parola sunt incorecte."), 401

        response = issue_authorization_code(request_digest, account, csrf=csrf, ip_hash=ip_hash)
        if response is None:
            abort(410)
        identity_cookie = _identity_session_serializer(pepper).dumps({
            "user_id": account["user_id"],
            "session_version": int(account["session_version"]),
        })
        response.set_cookie(
            "umn_identity_session", identity_cookie,
            max_age=OIDC_IDENTITY_SESSION_TTL, path="/", secure=True,
            httponly=True, samesite="Lax",
        )
        return response


    @bp.route("/nextcloud/openid/logout", methods=["GET", "POST"])
    def oidc_logout():
        target = str(request.values.get("post_logout_redirect_uri", ""))
        state = str(request.values.get("state", ""))
        user = _identity_session_user(db, now, pepper)
        user_id = str(user["user_id"]) if user else ""
        if not user_id:
            id_token_hint = str(request.values.get("id_token_hint", ""))
            if id_token_hint:
                try:
                    _, signing_key = ensure()
                    hint_claims = jwt.decode(
                        id_token_hint, signing_key.public_key(), algorithms=["RS256"],
                        issuer=OIDC_ISSUER, audience=OIDC_CLIENT_ID,
                        options={"require": ["iss", "sub", "aud", "iat", "exp"]},
                    )
                    user_id = str(hint_claims.get("sub", ""))
                except jwt.PyJWTError:
                    user_id = ""
        if user_id:
            with db() as conn:
                conn.execute(
                    "UPDATE oidc_refresh_tokens SET revoked_at=COALESCE(revoked_at,?) WHERE user_id=? AND client_id=?",
                    (now(), user_id, OIDC_CLIENT_ID),
                )
        if target:
            parsed = urlsplit(target)
            if parsed.scheme != "https" or parsed.netloc != "cloud.umn.internal" or parsed.username or parsed.password:
                return _oauth_error("invalid_request", 400)
            if state:
                target += ("&" if "?" in target else "?") + urlencode({"state": state})
            response = redirect(target, code=303)
        else:
            response = Response("<!doctype html><html><meta charset=\"utf-8\"><p>Sesiunea UMN Identity a fost închisă.</p></html>", content_type="text/html; charset=utf-8")
        response.delete_cookie(
            "umn_identity_session", path="/", secure=True,
            httponly=True, samesite="Lax",
        )
        return _no_store(response)
    @bp.post("/nextcloud/openid/token")
    def oidc_token():
        auth = request.authorization
        auth_type = str(auth.type or "").lower() if auth else ""
        client_id = str(auth.username if auth and auth_type == "basic" else request.form.get("client_id", ""))
        client_secret = str(auth.password if auth and auth_type == "basic" else request.form.get("client_secret", ""))
        if client_id != OIDC_CLIENT_ID or not hmac.compare_digest(client_secret, _client_secret(pepper)):
            return _oauth_error("invalid_client", 401)
        grant_type = str(request.form.get("grant_type", ""))
        if grant_type == "refresh_token":
            refresh_token = str(request.form.get("refresh_token", ""))
            if not refresh_token or len(refresh_token) > 256:
                return _oauth_error("invalid_grant", 400)
            refresh_digest = _request_hash(refresh_token, token_digest)
            with db() as conn:
                row = conn.execute(
                    "SELECT * FROM oidc_refresh_tokens WHERE token_hash=? AND client_id=? AND revoked_at IS NULL AND expires_at>=?",
                    (refresh_digest, client_id, now()),
                ).fetchone()
                if not row:
                    return _oauth_error("invalid_grant", 400)
                account = conn.execute(
                    "SELECT user_id,username,email,status,session_version FROM accounts WHERE user_id=?",
                    (row["user_id"],),
                ).fetchone()
                if (not account or account["status"] != "active"
                        or int(account["session_version"]) != int(row["session_version"])):
                    conn.execute(
                        "UPDATE oidc_refresh_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
                        (now(), refresh_digest),
                    )
                    return _oauth_error("invalid_grant", 400)
                conn.execute(
                    "UPDATE oidc_refresh_tokens SET revoked_at=? WHERE token_hash=? AND revoked_at IS NULL",
                    (now(), refresh_digest),
                )
                rotated_refresh_token = secrets.token_urlsafe(48)
                conn.execute(
                    "INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,session_version,auth_time,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                    (_request_hash(rotated_refresh_token, token_digest), account["user_id"], client_id,
                     row["scope"], int(account["session_version"]), int(row["auth_time"]), now(), now() + OIDC_REFRESH_TOKEN_TTL),
                )
                scope = str(row["scope"])
            stamp = now()
            key_id, private_key = ensure()
            common = {"iss": OIDC_ISSUER, "sub": account["user_id"], "aud": client_id,
                      "iat": stamp, "session_version": int(account["session_version"])}
            access_token = jwt.encode(
                {**common, "exp": stamp + OIDC_ACCESS_TOKEN_TTL, "scope": scope,
                 "jti": secrets.token_urlsafe(18), "token_use": "access"},
                private_key, algorithm="RS256", headers={"kid": key_id, "typ": "at+jwt"},
            )
            id_token = jwt.encode(
                {**common, "exp": stamp + OIDC_ID_TOKEN_TTL, "auth_time": int(row["auth_time"]),
                 "preferred_username": account["username"], "name": account["username"],
                 "email": account["email"], "email_verified": True},
                private_key, algorithm="RS256", headers={"kid": key_id},
            )
            return jsonify(
                access_token=access_token, token_type="Bearer", expires_in=OIDC_ACCESS_TOKEN_TTL,
                refresh_token=rotated_refresh_token, refresh_expires_in=OIDC_REFRESH_TOKEN_TTL,
                id_token=id_token, scope=scope,
            )
        if grant_type != "authorization_code":
            return _oauth_error("unsupported_grant_type", 400)
        code = str(request.form.get("code", ""))
        redirect_uri = str(request.form.get("redirect_uri", ""))
        verifier = str(request.form.get("code_verifier", ""))
        if not code or len(code) > 160 or not _valid_nextcloud_redirect_uri(redirect_uri):
            return _oauth_error("invalid_grant", 400)
        if not re.fullmatch(r"[A-Za-z0-9._~-]{43,128}", verifier):
            return _oauth_error("invalid_grant", 400)
        challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())
        digest = _request_hash(code, token_digest)
        refresh_token = secrets.token_urlsafe(48)
        with db() as conn:
            row = conn.execute(
                "SELECT * FROM oidc_authorization_codes WHERE code_hash=? AND consumed_at IS NULL AND expires_at>=?",
                (digest, now()),
            ).fetchone()
            if (not row or row["client_id"] != client_id or row["redirect_uri"] != redirect_uri
                    or not hmac.compare_digest(str(row["code_challenge"]), challenge)):
                if row:
                    conn.execute(
                        "UPDATE oidc_authorization_codes SET consumed_at=? WHERE code_hash=? AND consumed_at IS NULL",
                        (now(), digest),
                    )
                return _oauth_error("invalid_grant", 400)
            account = conn.execute(
                "SELECT user_id,username,email,status,session_version FROM accounts WHERE user_id=?",
                (row["user_id"],),
            ).fetchone()
            if (not account or account["status"] != "active"
                    or int(account["session_version"]) != int(row["session_version"])):
                conn.execute(
                    "UPDATE oidc_authorization_codes SET consumed_at=? WHERE code_hash=?",
                    (now(), digest),
                )
                return _oauth_error("invalid_grant", 400)
            conn.execute(
                "UPDATE oidc_authorization_codes SET consumed_at=? WHERE code_hash=? AND consumed_at IS NULL",
                (now(), digest),
            )
            conn.execute(
                "INSERT INTO oidc_refresh_tokens(token_hash,user_id,client_id,scope,session_version,auth_time,created_at,expires_at) VALUES(?,?,?,?,?,?,?,?)",
                (_request_hash(refresh_token, token_digest), account["user_id"], client_id,
                 row["scope"], int(account["session_version"]), now(), now(), now() + OIDC_REFRESH_TOKEN_TTL),
            )
        stamp = now()
        key_id, private_key = ensure()
        common = {"iss": OIDC_ISSUER, "sub": account["user_id"], "aud": client_id,
                  "iat": stamp, "session_version": int(account["session_version"])}
        access_token = jwt.encode(
            {**common, "exp": stamp + OIDC_ACCESS_TOKEN_TTL, "scope": row["scope"],
             "jti": secrets.token_urlsafe(18), "token_use": "access"},
            private_key, algorithm="RS256", headers={"kid": key_id, "typ": "at+jwt"},
        )
        id_token = jwt.encode(
            {**common, "exp": stamp + OIDC_ID_TOKEN_TTL, "auth_time": stamp,
             "nonce": row["nonce"], "preferred_username": account["username"],
             "name": account["username"], "email": account["email"], "email_verified": True},
            private_key, algorithm="RS256", headers={"kid": key_id},
        )
        return jsonify(
            access_token=access_token, token_type="Bearer", expires_in=OIDC_ACCESS_TOKEN_TTL,
            refresh_token=refresh_token, refresh_expires_in=OIDC_REFRESH_TOKEN_TTL,
            id_token=id_token, scope=row["scope"],
        )
    @bp.route("/nextcloud/openid/userinfo", methods=["GET", "POST"])
    def oidc_userinfo():
        header = str(request.headers.get("Authorization", ""))
        if not header.lower().startswith("bearer "):
            return _oauth_error("invalid_token", 401)
        token = header[7:].strip()
        key_id, private_key = ensure()
        try:
            claims = jwt.decode(
                token, private_key.public_key(), algorithms=["RS256"],
                issuer=OIDC_ISSUER, audience=OIDC_CLIENT_ID,
                options={"require": ["iss", "sub", "aud", "iat", "exp", "scope", "token_use", "session_version"]},
            )
        except jwt.PyJWTError:
            return _oauth_error("invalid_token", 401)
        if claims.get("token_use") != "access":
            return _oauth_error("invalid_token", 401)
        with db() as conn:
            account = conn.execute(
                "SELECT user_id,username,email,status,session_version FROM accounts WHERE user_id=?",
                (claims["sub"],),
            ).fetchone()
        if (not account or account["status"] != "active"
                or int(account["session_version"]) != int(claims["session_version"])):
            return _oauth_error("invalid_token", 401)
        scopes = set(str(claims.get("scope", "")).split())
        result = {"sub": account["user_id"]}
        if "profile" in scopes:
            result.update({"preferred_username": account["username"], "name": account["username"]})
        if "email" in scopes:
            result.update({"email": account["email"], "email_verified": True})
        return jsonify(result)
