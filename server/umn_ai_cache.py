"""UMN persistent, privacy-filtered local AI cache.

The database is restored/saved by the Admin GitHub Actions workflow. It stores
exact local answers, compact conversation memory and reusable context metadata.
It deliberately does not serialize llama.cpp KV tensors: those are process-,
model- and build-specific and must stay in the live inference server.
"""
from __future__ import annotations

import hashlib
import json
from contextlib import contextmanager
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

_CACHE_SCHEMA = 1
_DEFAULT_TTL = 30 * 24 * 60 * 60
_MAX_TEXT_CHARS = 24000
_DB_INIT_LOCK = threading.Lock()
_DB_INITIALIZED_PATH = ""
_SECRET_PATTERNS = [
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]{16,}"), "Bearer [REDACTED]"),
    (re.compile(r"""(?i)["']?(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cvv|cvc|security[_ ]code)["']?\s*[:=]\s*["']?([^"'\s,;}]+)["']?"""), r"\1=[REDACTED]"),
    (re.compile(r"(?i)(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cvv|cvc|security[_ ]code)\s*[:=]\s*[^\s,;]+"), r"\1=[REDACTED]"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)"), "[REDACTED CARD NUMBER]"),
    (re.compile(r"(?i)\b(CVV|CVC|security code)\s+\d{3,4}\b"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)(cookie\s*[:=]\s*)[^\r\n]+"), r"\1[REDACTED]"),
]


def _db_path() -> Path:
    configured = os.environ.get("UMN_AI_CACHE_DIR", "").strip()
    root = Path(configured) if configured else Path(__file__).resolve().parent.parent / ".umn-ai-memory-cache"
    root.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        os.chmod(root, 0o700)
    except OSError:
        pass
    return root / "umn-ai-memory.sqlite3"


def redact(value: Any) -> str:
    text = str(value or "")[:_MAX_TEXT_CHARS]
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def _redact_structure(value: Any) -> Any:
    sensitive = re.compile(r"(?i)^(password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|cvv|cvc|security[_ ]code|cookie)$")
    if isinstance(value, dict):
        return {str(key): ("[REDACTED]" if sensitive.fullmatch(str(key)) else _redact_structure(item))
                for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_structure(item) for item in value[:500]]
    if isinstance(value, str):
        return redact(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(value)


def _connect() -> sqlite3.Connection:
    global _DB_INITIALIZED_PATH
    db_path = str(_db_path())
    connection = sqlite3.connect(db_path, timeout=10)
    try:
        os.chmod(db_path, 0o600)
    except OSError:
        pass
    connection.execute("PRAGMA busy_timeout=10000")
    if _DB_INITIALIZED_PATH != db_path:
        with _DB_INIT_LOCK:
            if _DB_INITIALIZED_PATH != db_path:
                connection.execute("PRAGMA journal_mode=WAL")
                connection.executescript("""
                  CREATE TABLE IF NOT EXISTS response_cache (
                    cache_key TEXT PRIMARY KEY, scope_hash TEXT NOT NULL, model TEXT NOT NULL,
                    answer_json TEXT NOT NULL, prompt_json TEXT NOT NULL,
                    created_at REAL NOT NULL, last_access REAL NOT NULL, hits INTEGER NOT NULL DEFAULT 0,
                    prompt_tokens INTEGER NOT NULL DEFAULT 0, completion_tokens INTEGER NOT NULL DEFAULT 0
                  );
                  CREATE INDEX IF NOT EXISTS response_cache_scope_idx ON response_cache(scope_hash, last_access);
                  CREATE TABLE IF NOT EXISTS conversation_memory (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, scope_hash TEXT NOT NULL, model TEXT NOT NULL,
                    role TEXT NOT NULL, content TEXT NOT NULL, created_at REAL NOT NULL
                  );
                  CREATE INDEX IF NOT EXISTS conversation_memory_scope_idx ON conversation_memory(scope_hash, id);
                  CREATE TABLE IF NOT EXISTS context_cache (
                    scope_hash TEXT NOT NULL, chat_id TEXT NOT NULL, context_json TEXT NOT NULL,
                    updated_at REAL NOT NULL, PRIMARY KEY(scope_hash, chat_id)
                  );
                  CREATE TABLE IF NOT EXISTS cache_metadata (
                    name TEXT PRIMARY KEY, value TEXT NOT NULL
                  );
                """)
                connection.execute("INSERT OR REPLACE INTO cache_metadata(name,value) VALUES('schema',?)", (str(_CACHE_SCHEMA),))
                connection.commit()
                _DB_INITIALIZED_PATH = db_path
    connection.execute("PRAGMA synchronous=NORMAL")
    return connection

@contextmanager
def _db():
    connection = _connect()
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()


def scope_id(instance_id: str, account_id: str) -> str:
    return hashlib.sha256((str(instance_id) + ":" + str(account_id)).encode("utf-8")).hexdigest()


def make_key(scope_hash: str, model: str, messages: list[dict], context: dict | None = None) -> str:
    payload = {
        "schema": _CACHE_SCHEMA,
        "scope": scope_hash,
        "model": str(model),
        "messages": [{"role": str(x.get("role") or ""), "content": redact(x.get("content"))}
                     for x in (messages or []) if isinstance(x, dict)],
        "context": _redact_structure(context or {}),
    }
    encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def make_normalized_key(scope_hash: str, model: str, messages: list[dict], context: dict | None = None) -> str:
    """Conservative sixth cache: normalize whitespace only, never semantic meaning."""
    normalized = []
    for item in (messages or []):
        if not isinstance(item, dict):
            continue
        content = re.sub(r"\\s+", " ", redact(item.get("content"))).strip()
        normalized.append({"role": str(item.get("role") or ""), "content": content})
    key = make_key(scope_hash, model, normalized, context)
    return "normalized-v1:" + key


def get_response(cache_key: str, ttl_seconds: int = _DEFAULT_TTL) -> dict | None:
    now = time.time()
    with _db() as db:
        row = db.execute(
            "SELECT answer_json,created_at FROM response_cache WHERE cache_key=?",
            (str(cache_key),)
        ).fetchone()
        if not row:
            return None
        if now - float(row[1]) > ttl_seconds:
            db.execute("DELETE FROM response_cache WHERE cache_key=?", (str(cache_key),))
            return None
        db.execute("UPDATE response_cache SET last_access=?,hits=hits+1 WHERE cache_key=?",
                   (now, str(cache_key)))
        try:
            answer = json.loads(row[0])
        except (TypeError, ValueError):
            db.execute("DELETE FROM response_cache WHERE cache_key=?", (str(cache_key),))
            return None
        return answer if isinstance(answer, dict) and isinstance(answer.get("reply"), str) else None


def put_response(cache_key: str, scope_hash: str, model: str, messages: list[dict], answer: dict) -> None:
    if not isinstance(answer, dict) or answer.get("action") is not None:
        return
    reply = redact(answer.get("reply", ""))
    if not reply.strip() or len(reply) > _MAX_TEXT_CHARS:
        return
    safe_answer = {"reply": reply, "action": None}
    prompt = [{"role": str(x.get("role") or ""), "content": redact(x.get("content"))}
              for x in (messages or []) if isinstance(x, dict)]
    prompt_json = json.dumps(prompt, ensure_ascii=False, separators=(",", ":"))
    answer_json = json.dumps(safe_answer, ensure_ascii=False, separators=(",", ":"))
    now = time.time()
    with _db() as db:
        db.execute("""
          INSERT INTO response_cache(cache_key,scope_hash,model,answer_json,prompt_json,created_at,last_access,prompt_tokens,completion_tokens)
          VALUES(?,?,?,?,?,?,?,?,?)
          ON CONFLICT(cache_key) DO UPDATE SET answer_json=excluded.answer_json,
            prompt_json=excluded.prompt_json,created_at=excluded.created_at,last_access=excluded.last_access
        """, (str(cache_key), str(scope_hash), str(model), answer_json, prompt_json, now, now,
              max(1, len(prompt_json) // 4), max(1, len(reply) // 4)))
        # Bound cache growth and keep recently reused answers.
        db.execute("""DELETE FROM response_cache WHERE cache_key IN (
          SELECT cache_key FROM response_cache ORDER BY last_access DESC LIMIT -1 OFFSET 12000
        )""")


def remember_conversation(scope_hash: str, model: str, messages: list[dict], reply: str) -> None:
    now = time.time()
    rows = []
    for item in (messages or [])[-16:]:
        if isinstance(item, dict) and item.get("role") in {"user", "assistant"}:
            content = redact(item.get("content", ""))
            if content.strip():
                rows.append((str(scope_hash), str(model), str(item["role"]), content, now))
    safe_reply = redact(reply)
    if safe_reply.strip():
        rows.append((str(scope_hash), str(model), "assistant", safe_reply[:_MAX_TEXT_CHARS], now))
    if not rows:
        return
    with _db() as db:
        db.executemany("INSERT INTO conversation_memory(scope_hash,model,role,content,created_at) VALUES(?,?,?,?,?)", rows)
        db.execute("""DELETE FROM conversation_memory WHERE id IN (
          SELECT id FROM conversation_memory WHERE scope_hash=? ORDER BY id DESC LIMIT -1 OFFSET 5000
        )""", (str(scope_hash),))



def get_recent_memory(scope_hash: str, model: str, limit: int = 6) -> list[dict]:
    """Return a small, redacted cross-chat memory for this owner and model."""
    limit = max(1, min(12, int(limit)))
    with _db() as db:
        rows = db.execute(
            "SELECT role,content,created_at FROM conversation_memory "
            "WHERE scope_hash=? AND model=? ORDER BY id DESC LIMIT ?",
            (str(scope_hash), str(model), limit)
        ).fetchall()
    return [{"role": str(row[0]), "content": redact(row[1]),
             "created_at": float(row[2])} for row in reversed(rows)
            if str(row[1]).strip()]

def set_context(scope_hash: str, chat_id: str, context: dict) -> None:
    if not isinstance(context, dict) or not chat_id:
        return
    safe = json.dumps(_redact_structure(context), ensure_ascii=False, sort_keys=True)[:20000]
    with _db() as db:
        db.execute("""INSERT INTO context_cache(scope_hash,chat_id,context_json,updated_at) VALUES(?,?,?,?)
          ON CONFLICT(scope_hash,chat_id) DO UPDATE SET context_json=excluded.context_json,updated_at=excluded.updated_at""",
          (str(scope_hash), str(chat_id)[:80], safe, time.time()))


def get_context(scope_hash: str, chat_id: str, ttl_seconds: int = 86400) -> dict:
    with _db() as db:
        row = db.execute("SELECT context_json,updated_at FROM context_cache WHERE scope_hash=? AND chat_id=?",
                         (str(scope_hash), str(chat_id)[:80])).fetchone()
        if not row or time.time() - float(row[1]) > ttl_seconds:
            return {}
        try:
            value = json.loads(row[0])
        except (TypeError, ValueError):
            return {}
        return value if isinstance(value, dict) else {}


def stats() -> dict:
    with _db() as db:
        responses = int(db.execute("SELECT COUNT(*) FROM response_cache").fetchone()[0])
        conversations = int(db.execute("SELECT COUNT(*) FROM conversation_memory").fetchone()[0])
        contexts = int(db.execute("SELECT COUNT(*) FROM context_cache").fetchone()[0])
        hits = int(db.execute("SELECT COALESCE(SUM(hits),0) FROM response_cache").fetchone()[0])
    path = _db_path()
    return {"schema": _CACHE_SCHEMA, "response_entries": responses, "conversation_records": conversations,
            "context_entries": contexts, "response_cache_hits": hits,
            "database_bytes": path.stat().st_size if path.exists() else 0}
