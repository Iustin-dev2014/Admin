"""UMN Admin-side AI gateway.

Provider credentials stay exclusively on the Admin node. Minecraft Hosting
receives only short-lived, authenticated responses and never receives API keys.
"""
import json
import ipaddress
import hashlib
import logging
import os
import secrets
import subprocess
import sys
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
import re
import threading
import time
import unicodedata
from urllib.parse import quote

import requests
from flask import Response, jsonify, request, stream_with_context

PROVIDERS = {"ChatGPT", "Gemini", "Claude", "Grok"}
_RATE_LOCK = threading.RLock()
_RATE_BUCKETS = {}
_AI_CONTEXT_LOCK = threading.RLock()
_AI_CONTEXT_CACHE = {}
_AI_WORKER_LOCK = threading.RLock()
_AI_WORKERS = {}
_AI_ACCESS_LOCK = threading.RLock()
_AI_ACCESS_TOKENS = {}
_AI_OPTIMIZER_LOCK = threading.Lock()
_AI_OPTIMIZER_CACHE = {}
_LOGGER = logging.getLogger("umn.ai")
_SYSTEM_PROMPT = """Ești asistentul UMN pentru Minecraft Hosting și DASHBIRD Admin.
Răspunde în limba utilizatorului. Pentru română, scrie natural, fluent și firesc, cu diacritice.
Folosește propoziții scurte și clare. Nu folosi metafore, introduceri pompoase, traduceri literale sau formulări rigide.
Începe direct cu răspunsul. Dacă utilizatorul cere doar un răspuns scurt, răspunde scurt.
Folosește numai contextul tehnic primit; nu inventa starea serverului, compatibilitatea unui mod sau rezultatul unei operațiuni.
Nu spune niciodată că ai pornit serverul, ai instalat un mod sau ai modificat ceva înainte ca operațiunea să fie aprobată și confirmată de aplicație.
IMPORTANT PENTRU COMENZI: când utilizatorul cere clar o operațiune, creează obligatoriu acțiunea JSON corespunzătoare. Nu răspunde doar cu instrucțiuni și nu cere confirmare în text; interfața va afișa automat cardul real de confirmare.
Exemple obligatorii:
- „Pornește serverul” => {"reply":"Am pregătit pornirea serverului. Confirmă operațiunea mai jos.","action":{"name":"server_start","args":{}}}
- „Oprește serverul” => {"reply":"Am pregătit oprirea serverului. Confirmă operațiunea mai jos.","action":{"name":"server_stop","args":{}}}
- „Repornește serverul” => {"reply":"Am pregătit repornirea serverului. Confirmă operațiunea mai jos.","action":{"name":"server_restart","args":{}}}
- „Instalează mod-ul JEI” => {"reply":"Am găsit cererea pentru JEI. Verific versiunea compatibilă; confirmă instalarea mai jos.","action":{"name":"mod_install","args":{"type":"mods","query":"JEI"}}}
- „Instalează pluginul EssentialsX” => {"reply":"Am găsit cererea pentru EssentialsX. Verific versiunea compatibilă; confirmă instalarea mai jos.","action":{"name":"mod_install","args":{"type":"plugins","query":"EssentialsX"}}}
Dacă numele modului/pluginului lipsește, întreabă utilizatorul ce nume dorește; nu inventa un nume.
Returnează EXCLUSIV JSON valid, fără Markdown, fără blocuri de cod și fără text înainte/după JSON:
{"reply":"răspuns pentru utilizator","action":null}
sau
{"reply":"explicație scurtă","action":{"name":"server_start","args":{}}}
Acțiuni permise: server_start, server_stop, server_restart, server_install, backup_create, backup_restore, mod_install, account_user_create, player_action, file_save, send_email.
Pentru server_install: minecraft, software și opțional loader, memory.
Pentru backup_restore: name.
Pentru mod_install: query (numele exact/căutabil al modului/pluginului) și type (mods sau plugins); folosește version_id numai dacă este deja cunoscut.
Pentru account_user_create: username și role; parola este generată local de Hosting și nu trebuie cerută ori inclusă.
Pentru player_action: name și action (kick, ban, pardon, op, deop, whitelist_add, whitelist_remove).
Pentru file_save: path și content, numai pentru fișierele serverului.
Pentru send_email: to (1–10 adrese), subject și body. Expeditorul este întotdeauna căsuța UMN Mail activă a Owner-ului; nu inventa adrese și nu cere parola.
Nu propune alte nume de acțiuni. Fiecare modificare cere aprobarea explicită a utilizatorului în interfață.
Nu cere parole, chei API, tokenuri, cookie-uri sau secrete și nu divulga datele altor utilizatori/instanțe.
Dacă informația nu este disponibilă, spune clar ce lipsește.
"""

def _rate_limited(key):
    now = time.time()
    with _RATE_LOCK:
        bucket = [stamp for stamp in _RATE_BUCKETS.get(key, []) if now - stamp < 60]
        if len(bucket) >= 20:
            _RATE_BUCKETS[key] = bucket
            return True
        bucket.append(now)
        _RATE_BUCKETS[key] = bucket
        return False

def _provider_configs():
    """Return configured slots in their original 1..10 positions; secrets stay on Admin."""
    raw = os.environ.get("UMN_AI_PROVIDERS_JSON", "").strip()
    entries = []
    occupied = set()
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = parsed.get("providers", [])
            if isinstance(parsed, list):
                for slot, item in enumerate(parsed[:10], 1):
                    if not isinstance(item, dict):
                        continue
                    provider = str(item.get("provider") or "").strip()
                    api_key = str(item.get("api_key") or item.get("key") or "").strip()
                    if provider not in PROVIDERS or not api_key:
                        continue
                    model = str(item.get("model") or "").strip()
                    entries.append({"slot": slot, "provider": provider, "api_key": api_key, "model": model})
                    occupied.add(slot)
        except (TypeError, ValueError):
            pass
    legacy_provider = os.environ.get("UMN_AI_API_PROVIDER", "").strip()
    legacy_key = os.environ.get("UMN_AI_API_KEY", "").strip()
    if legacy_provider in PROVIDERS and legacy_key and not any(
            x["provider"] == legacy_provider and x["api_key"] == legacy_key for x in entries):
        free_slot = next((slot for slot in range(1, 11) if slot not in occupied), None)
        if free_slot is not None:
            entries.append({"slot": free_slot, "provider": legacy_provider, "api_key": legacy_key, "model": ""})
    return sorted(entries, key=lambda x: x["slot"])[:10]


def _provider_slots():
    configured = {item["slot"]: item["provider"] for item in _provider_configs()}
    return [{"slot": slot, "configured": slot in configured,
             "provider": configured.get(slot)} for slot in range(1, 11)]


def _prepare_local_optimizers(model):
    """Prepare optional optimizers at most once per model per 30 minutes, never per chat turn."""
    key = str(model or "default")
    now = time.monotonic()
    cached = _AI_OPTIMIZER_CACHE.get(key)
    if cached and now - cached[0] < 1800:
        return bool(cached[1])
    with _AI_OPTIMIZER_LOCK:
        now = time.monotonic()
        cached = _AI_OPTIMIZER_CACHE.get(key)
        if cached and now - cached[0] < 1800:
            return bool(cached[1])
        script = Path(__file__).resolve().parent.parent / "scripts" / "umn_ai_performance.py"
        if not script.is_file():
            _LOGGER.warning("UMN AI Performance Engine is missing; continuing with Ollama defaults.")
            _AI_OPTIMIZER_CACHE[key] = (now, False)
            return False
        try:
            result = subprocess.run(
                [sys.executable, str(script), "--prepare-request", "--model", key],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=25, check=False)
            ok = result.returncode == 0
            if not ok:
                _LOGGER.warning("UMN optimizer preparation reported a non-fatal error: %s", (result.stdout or "")[-500:])
        except (OSError, subprocess.TimeoutExpired) as exc:
            _LOGGER.warning("UMN optimizer preparation skipped: %s", type(exc).__name__)
            ok = False
        _AI_OPTIMIZER_CACHE[key] = (time.monotonic(), ok)
        return ok


def _consume_ai_access_token(instance_id, payload):
    authorization = str(request.headers.get("Authorization", ""))
    token = authorization[7:].strip() if authorization.lower().startswith("bearer ") else ""
    if not token:
        return None
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with _AI_ACCESS_LOCK:
        record = _AI_ACCESS_TOKENS.pop(digest, None)
        now = time.time()
        for key, value in list(_AI_ACCESS_TOKENS.items()):
            if now > float(value.get("expires", 0)):
                _AI_ACCESS_TOKENS.pop(key, None)
    if not isinstance(record, dict) or now > float(record.get("expires", 0)):
        return None
    try:
        slot = int(payload.get("provider_slot") or 0)
    except (TypeError, ValueError):
        return None
    mode = str(payload.get("mode") or "")
    if record.get("instance_id") != instance_id or record.get("mode") != mode or record.get("provider_slot") != slot:
        return None
    return record


def _provider_config():
    entries = _provider_configs()
    if not entries or os.environ.get("UMN_AI_ENABLED", "").lower() != "true":
        return None, None
    return entries[0]["provider"], entries[0]["api_key"]


def _provider_model(entry):
    provider = entry["provider"]
    return str(entry.get("model") or {
        "ChatGPT": "gpt-6.2-sol",
        "Gemini": "gemini-3.8-flash",
        "Claude": "claude-haiku-5-5",
        "Grok": "grok-4.6",
    }[provider])


def _provider_stream(entry, messages, deadline):
    """Yield text deltas from one external provider or raise before fallback."""
    provider = entry["provider"]
    api_key = entry["api_key"]
    model = _provider_model(entry)
    remaining = max(1.0, deadline - time.monotonic())
    timeout = (4, max(5, min(24, remaining)))
    if provider == "Gemini":
        url = "https://generativelanguage.googleapis.com/v1beta/models/" + model + ":streamGenerateContent?alt=sse"
        body = {"systemInstruction": {"parts": [{"text": _SYSTEM_PROMPT}]},
                "contents": [{"role": "model" if m["role"] == "assistant" else "user",
                              "parts": [{"text": m["content"]}]} for m in messages],
                "generationConfig": {"temperature": 0.3, "maxOutputTokens": 1400,
                                     "responseMimeType": "application/json"}}
        with requests.post(url, headers={"x-goog-api-key": api_key}, json=body,
                           timeout=timeout, stream=True) as upstream:
            if not upstream.ok:
                try:
                    data = upstream.json()
                except Exception:
                    data = {"error": {"message": "HTTP " + str(upstream.status_code)}}
                raise RuntimeError(_error_text(data, upstream.status_code, api_key))
            upstream.encoding = "utf-8"
            for line in upstream.iter_lines(chunk_size=1, decode_unicode=True):
                if time.monotonic() > deadline:
                    raise requests.Timeout("Provider exceeded the UMN AI request deadline.")
                if not line or not line.startswith("data:"):
                    continue
                try:
                    packet = json.loads(line[5:].strip())
                except Exception:
                    continue
                if isinstance(packet.get("error"), dict):
                    raise RuntimeError(_error_text(packet, 502, api_key))
                parts = packet.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                for part in parts:
                    delta = str(part.get("text") or "")
                    if delta:
                        yield delta
        return

    if provider in {"ChatGPT", "Grok"}:
        url = "https://api.openai.com/v1/chat/completions" if provider == "ChatGPT" else "https://api.x.ai/v1/chat/completions"
        body = {"model": model, "messages": [{"role": "system", "content": _SYSTEM_PROMPT}] + messages,
                "stream": True}
        if provider == "ChatGPT":
            body["max_completion_tokens"] = 1400
        else:
            body["max_tokens"] = 1400
        with requests.post(url, headers={"Authorization": "Bearer " + api_key,
                                         "Content-Type": "application/json"},
                           json=body, timeout=timeout, stream=True) as upstream:
            if not upstream.ok:
                try:
                    data = upstream.json()
                except Exception:
                    data = {"error": {"message": "HTTP " + str(upstream.status_code)}}
                raise RuntimeError(_error_text(data, upstream.status_code, api_key))
            upstream.encoding = "utf-8"
            for line in upstream.iter_lines(chunk_size=1, decode_unicode=True):
                if time.monotonic() > deadline:
                    raise requests.Timeout("Provider exceeded the UMN AI request deadline.")
                if not line or not line.startswith("data:"):
                    continue
                value = line[5:].strip()
                if value == "[DONE]":
                    break
                try:
                    packet = json.loads(value)
                except Exception:
                    continue
                if isinstance(packet.get("error"), dict):
                    raise RuntimeError(_error_text(packet, 502, api_key))
                delta = packet.get("choices", [{}])[0].get("delta", {}).get("content") or ""
                if delta:
                    yield str(delta)
        return

    body = {"model": model, "max_tokens": 1400, "system": _SYSTEM_PROMPT,
            "messages": [{"role": m["role"], "content": m["content"]} for m in messages],
            "stream": True}
    with requests.post("https://api.anthropic.com/v1/messages",
                       headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                                "content-type": "application/json"},
                       json=body, timeout=timeout, stream=True) as upstream:
        if not upstream.ok:
            try:
                data = upstream.json()
            except Exception:
                data = {"error": {"message": "HTTP " + str(upstream.status_code)}}
            raise RuntimeError(_error_text(data, upstream.status_code, api_key))
        upstream.encoding = "utf-8"
        for line in upstream.iter_lines(chunk_size=1, decode_unicode=True):
            if time.monotonic() > deadline:
                raise requests.Timeout("Provider exceeded the UMN AI request deadline.")
            if not line or not line.startswith("data:"):
                continue
            try:
                packet = json.loads(line[5:].strip())
            except Exception:
                continue
            if packet.get("type") == "error" or isinstance(packet.get("error"), dict):
                raise RuntimeError(_error_text(packet, 502, api_key))
            delta = packet.get("delta", {}).get("text") or ""
            if delta:
                yield str(delta)


def _error_text(data, status, api_key=None):
    error = data.get("error", {}) if isinstance(data, dict) else {}
    message = str(error.get("message") or data.get("message") or ("HTTP " + str(status)))
    secrets_to_redact = [str(api_key)] if api_key else []
    secrets_to_redact.extend(x.get("api_key", "") for x in _provider_configs())
    for secret in secrets_to_redact:
        if secret:
            message = message.replace(secret, "[redacted]")
    return message[:600]


def _active_ai_workers():
    now = time.time()
    with _AI_WORKER_LOCK:
        for key, worker in list(_AI_WORKERS.items()):
            if now - float(worker.get("updated", 0)) > 90:
                _AI_WORKERS.pop(key, None)
        workers = [dict(x) for x in _AI_WORKERS.values()
                   if x.get("capacity") is True and now - float(x.get("updated", 0)) <= 90]
    return sorted(workers, key=lambda x: (float(x.get("cpu_percent", 100)), -int(x.get("memory_available_mb", 0))))


def _admin_cpu_pressure():
    try:
        with open("/proc/loadavg", "r", encoding="ascii") as stream:
            load = float(stream.read().split()[0])
        return load / max(1, os.cpu_count() or 1) >= 0.80
    except Exception:
        return False


def _stream_ollama(base_url, model, messages, deadline, num_threads=2):
    # First-token model loading can legitimately take over 30 seconds on CPU-only runners.
    timeout = (5, max(30, min(600, deadline - time.monotonic())))
    body = {"model": model, "stream": True, "format": "json", "think": False, "keep_alive": "30m",
            "messages": [{"role": "system", "content": _SYSTEM_PROMPT}] + messages,
            "options": {"temperature": 0.2, "num_ctx": 3072 if num_threads > 1 else 2048,
                        "num_predict": 700, "num_thread": max(1, min(4, int(num_threads)))}}
    with requests.post(base_url.rstrip("/") + "/api/chat", json=body,
                       headers={"Content-Type": "application/json"}, timeout=timeout, stream=True) as upstream:
        if not upstream.ok:
            try:
                data = upstream.json()
            except Exception:
                data = {"error": {"message": "Ollama HTTP " + str(upstream.status_code)}}
            raise RuntimeError(_error_text(data, upstream.status_code))
        upstream.encoding = "utf-8"
        for line in upstream.iter_lines(chunk_size=1, decode_unicode=True):
            if time.monotonic() > deadline:
                raise requests.Timeout("Ollama exceeded the UMN AI request deadline.")
            if not line:
                continue
            try:
                packet = json.loads(line)
            except Exception:
                continue
            if packet.get("error"):
                raise RuntimeError(str(packet["error"])[:500])
            delta = packet.get("message", {}).get("content") or ""
            if delta:
                yield str(delta)


def _apply_action_intent(answer, messages):
    """Recover clear, common Minecraft commands when a small model omits its JSON action."""
    if not isinstance(answer, dict) or answer.get("action"):
        return answer
    last_user = next((str(item.get("content") or "") for item in reversed(messages)
                      if isinstance(item, dict) and item.get("role") == "user"), "")
    if not last_user:
        return answer
    normalized = "".join(ch for ch in unicodedata.normalize("NFKD", last_user.lower())
                         if not unicodedata.combining(ch))
    # Do not turn questions about a failure or explicit negations into commands.
    if re.search(r"\b(de ce|cum|de unde|nu vreau|nu-mi|nu mai|nu)\b.{0,35}\b(porneste|pornesti|porni|opreste|opresti|repor|instaleaza|instalezi)\b", normalized):
        return answer
    patterns = (
        (r"\b(reporneste|re porneste|restart)\b.{0,45}\b(server|serverul)\b|\b(server|serverul)\b.{0,45}\b(reporneste|restart)\b",
         "server_restart", "Am pregătit repornirea serverului. Confirmă operațiunea mai jos."),
        (r"\b(porneste|pornesti|pornim|porni|start)\b.{0,45}\b(server|serverul)\b|\b(server|serverul)\b.{0,45}\b(porneste|pornesti|pornim|start)\b",
         "server_start", "Am pregătit pornirea serverului. Confirmă operațiunea mai jos."),
        (r"\b(opreste|opresti|oprim|stop)\b.{0,45}\b(server|serverul)\b|\b(server|serverul)\b.{0,45}\b(opreste|opresti|stop)\b",
         "server_stop", "Am pregătit oprirea serverului. Confirmă operațiunea mai jos."),
    )
    for pattern, name, reply in patterns:
        if re.search(pattern, normalized):
            return {"reply": reply, "action": {"name": name, "args": {}}}
    mod_match = re.search(
        r"\b(instaleaza|instalezi|adauga|pune|baga|bagi|bage)\b.{0,55}\b(mod|plugin)(?:ul)?\b(?:\s+(?:numit|numita|:)?\s*([a-z0-9][a-z0-9 _.+-]{1,70}))?",
        normalized)
    if mod_match:
        kind = "plugins" if mod_match.group(2).startswith("plugin") else "mods"
        query = (mod_match.group(3) or "").strip(" .,!?:;")
        query = re.split(r"\s+(?:pe server|pentru server|compatibil|te rog|multumesc)\b", query)[0].strip()
        if not query:
            return {"reply": "Ce mod sau plugin vrei să instalez? Spune-mi numele lui.", "action": None}
        return {"reply": "Am pregătit căutarea pentru " + query + ". Verific versiunea compatibilă; confirmă instalarea mai jos.",
                "action": {"name": "mod_install", "args": {"type": kind, "query": query[:120]}}}
    return answer


def _parse_answer(raw):
    value = str(raw or "").strip()
    if value.startswith("```"):
        value = re.sub(r"^\`\`\`(?:json)?\s*|\s*\`\`\`$", "", value, flags=re.I)
    try:
        data = json.loads(value)
    except Exception:
        match = re.search(r"\{.*\}", value, flags=re.S)
        if not match:
            return {"reply": value[:6000], "action": None}
        try:
            data = json.loads(match.group(0))
        except Exception:
            return {"reply": value[:6000], "action": None}
    if not isinstance(data, dict):
        return {"reply": "Nu am putut interpreta răspunsul AI.", "action": None}
    reply = str(data.get("reply") or "")[:6000]
    action = data.get("action")
    allowed_actions = {"server_start","server_stop","server_restart","server_install","backup_create","backup_restore","mod_install","account_user_create","player_action","file_save","send_email"}
    if not isinstance(action, dict) or action.get("name") not in allowed_actions:
        action = None
    else:
        name = action["name"]
        args = action.get("args", {})
        if not isinstance(args, dict):
            action = None
        else:
            schemas = {
                "server_install": {"minecraft","software","loader","memory"},
                "backup_restore": {"name"},
                "mod_install": {"version_id","query","type"},
                "account_user_create": {"username","role"},
                "player_action": {"name","action"},
                "file_save": {"path","content"},
                "send_email": {"to","subject","body"},
            }
            clean = {}
            for k, value in args.items():
                if k not in schemas.get(name,set()):
                    continue
                if name == "send_email" and k == "to" and isinstance(value, list):
                    value = ", ".join(str(item) for item in value[:10])
                limit = 400000 if k == "content" else 30000 if k == "body" else 1200 if k == "to" else 200 if k == "subject" else 160
                clean[k] = str(value)[:limit]
            required = {
                "server_install":("minecraft","software"), "backup_restore":("name",),
                "mod_install":("type",), "account_user_create":("username","role"),
                "player_action":("name","action"), "file_save":("path","content"), "send_email":("to","subject","body")
            }.get(name,())
            if any(not clean.get(k) for k in required):
                action = None
            elif name == "mod_install" and (clean.get("type") not in {"mods","plugins"} or not (clean.get("query") or clean.get("version_id"))):
                action = None
            elif name == "account_user_create" and clean.get("role") not in {"Admin","Moderator"}:
                action = None
            elif name == "player_action" and clean.get("action") not in {"kick","ban","pardon","op","deop","whitelist_add","whitelist_remove"}:
                action = None
            elif name == "send_email" and len(re.split(r"[,;]",clean.get("to",""))) > 10:
                action = None
            else:
                action = {"name":name,"args":clean}
    return {"reply": reply or "Am pregătit răspunsul.", "action": action}

def register_ai_routes(app, require_tag, owner_mailbox_context, instance_id_re, load_mailboxes, decrypt_mail_password, atomic_json=None, persist_paths=None):

    # Chats are stored only on Admin and scoped to the authenticated instance + Owner.
    _chat_path = Path(__file__).resolve().parent.parent / "database" / "ai-chats.json"
    _chat_lock = threading.RLock()

    def _chat_store():
        try:
            value = json.loads(_chat_path.read_text(encoding="utf-8"))
            return value if isinstance(value, dict) else {}
        except (FileNotFoundError, ValueError, OSError):
            return {}

    def _chat_save(store, message):
        if atomic_json:
            atomic_json(_chat_path, store)
        else:
            _chat_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = _chat_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
            tmp.replace(_chat_path)
        # Queue persistence outside the request; never block token delivery on Git/Vault.
        if persist_paths:
            def _persist():
                try:
                    persist_paths([_chat_path], message)
                except Exception:
                    app.logger.exception("UMN AI chat persistence is delayed.")
            threading.Thread(target=_persist, daemon=True, name="umn-ai-chat-persist").start()

    def _chat_owner(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return None, (jsonify(ok=False, error="Invalid UMN instance identity."), 400)
        remote_ip = require_tag("tag:umn-instance")
        return owner_mailbox_context(instance_id, remote_ip), None

    @app.get("/api/v1/ai/chats/<instance_id>")
    def umn_ai_chats_list(instance_id):
        account_id, error = _chat_owner(instance_id)
        if error: return error
        with _chat_lock:
            records = _chat_store().get(instance_id + ":" + str(account_id), {})
        items = [{"id": k, "title": str(v.get("title") or "Conversație nouă")[:100],
                  "updated_at": v.get("updated_at"), "message_count": len(v.get("messages", []))}
                 for k, v in records.items() if isinstance(v, dict)]
        items.sort(key=lambda x: str(x.get("updated_at") or ""), reverse=True)
        return jsonify(ok=True, chats=items[:100])

    @app.get("/api/v1/ai/chats/<instance_id>/<chat_id>")
    def umn_ai_chat_get(instance_id, chat_id):
        account_id, error = _chat_owner(instance_id)
        if error: return error
        if not re.fullmatch(r"[A-Za-z0-9_-]{12,80}", chat_id):
            return jsonify(ok=False, error="ID conversație invalid."), 400
        with _chat_lock:
            record = _chat_store().get(instance_id + ":" + str(account_id), {}).get(chat_id)
        if not isinstance(record, dict):
            return jsonify(ok=False, error="Conversația nu există."), 404
        return jsonify(ok=True, chat=record)

    @app.post("/api/v1/ai/chats/<instance_id>")
    def umn_ai_chat_save(instance_id):
        account_id, error = _chat_owner(instance_id)
        if error: return error
        payload = request.get_json(silent=True) or {}
        chat_id = str(payload.get("id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{12,80}", chat_id):
            return jsonify(ok=False, error="ID conversație invalid."), 400
        messages = payload.get("messages")
        if not isinstance(messages, list) or len(messages) > 200:
            return jsonify(ok=False, error="Istoric invalid."), 400
        clean = []
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
                return jsonify(ok=False, error="Mesaj invalid."), 400
            content = item.get("content")
            if not isinstance(content, str) or len(content) > 8000:
                return jsonify(ok=False, error="Mesaj prea lung."), 400
            clean.append({"role": item["role"], "content": content})
        title = str(payload.get("title") or "Conversație nouă")[:100]
        key = instance_id + ":" + str(account_id)
        with _chat_lock:
            store = _chat_store()
            records = store.setdefault(key, {})
            records[chat_id] = {"title": title, "messages": clean, "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
            # Bound storage per Owner.
            if len(records) > 100:
                oldest = sorted(records, key=lambda k: str(records[k].get("updated_at") or ""))[:-100]
                for old in oldest: records.pop(old, None)
            _chat_save(store, "UMN: save AI conversation")
        return jsonify(ok=True, saved=True)

    @app.delete("/api/v1/ai/chats/<instance_id>/<chat_id>")
    def umn_ai_chat_delete(instance_id, chat_id):
        account_id, error = _chat_owner(instance_id)
        if error: return error
        key = instance_id + ":" + str(account_id)
        with _chat_lock:
            store = _chat_store()
            records = store.get(key, {})
            if chat_id not in records:
                return jsonify(ok=False, error="Conversația nu există."), 404
            records.pop(chat_id, None)
            _chat_save(store, "UMN: delete AI conversation")
        return jsonify(ok=True, deleted=True)

    @app.get("/api/ai/providers")
    def umn_ai_provider_slots():
        instance_id = str(request.args.get("instance_id") or "").strip()
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        owner_mailbox_context(instance_id, remote_ip)
        local_ready = False
        if os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true":
            try:
                local_ready = requests.get("http://127.0.0.1:11434/api/version", timeout=(1, 2)).ok
            except requests.RequestException:
                local_ready = False
        return jsonify(ok=True, providers=_provider_slots(), local_available=local_ready,
                       local_model=os.environ.get("UMN_OLLAMA_MODEL", "qwen3:4b"))

    @app.post("/api/ai/ollama/token")
    def umn_ai_issue_ollama_token():
        payload = request.get_json(silent=True) or {}
        instance_id = str(payload.get("instance_id") or "").strip()
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        owner_mailbox_context(instance_id, remote_ip)
        if _rate_limited("token:" + instance_id):
            return jsonify(ok=False, error="Prea multe cereri de autorizare AI. Încearcă din nou peste un minut."), 429
        mode = str(payload.get("mode") or "")
        try:
            provider_slot = int(payload.get("provider_slot") or 0)
        except (TypeError, ValueError):
            provider_slot = 0
        if mode not in {"local", "cloud"} or not 0 <= provider_slot <= 10:
            return jsonify(ok=False, error="AI mode or provider slot is invalid."), 400
        if mode == "cloud":
            if os.environ.get("UMN_AI_ENABLED", "").lower() != "true":
                return jsonify(ok=False, error="Furnizorii cloud sunt dezactivați în Admin."), 503
            selected = next((x for x in _provider_configs() if x["slot"] == provider_slot), None)
            if not selected:
                return jsonify(ok=False, error="Cheia cloud selectată nu este configurată în Admin."), 409
        else:
            if os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() != "true":
                return jsonify(ok=False, error="AI-ul local Ollama nu este activ pe Admin."), 503
            try:
                local_health = requests.get("http://127.0.0.1:11434/api/version", timeout=(1, 2))
                if not local_health.ok:
                    return jsonify(ok=False, error="API-ul Ollama de pe Admin nu este pregătit."), 503
            except requests.RequestException:
                return jsonify(ok=False, error="Ollama este configurat, dar API-ul local de pe Admin nu răspunde încă."), 503
        token = secrets.token_urlsafe(36)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        expires = time.time() + 180
        with _AI_ACCESS_LOCK:
            _AI_ACCESS_TOKENS[digest] = {
                "instance_id": instance_id, "mode": mode, "provider_slot": provider_slot,
                "expires": expires,
            }
        return jsonify(ok=True, token=token, token_type="Bearer", expires_in=180,
                       mode=mode, provider_slot=provider_slot)

    @app.post("/api/v1/ai/worker/register/<instance_id>")
    def umn_ai_worker_register(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        owner_mailbox_context(instance_id, remote_ip)
        try:
            worker_ip = ipaddress.ip_address(str(request.remote_addr or ""))
            if worker_ip not in ipaddress.ip_network("100.64.0.0/10"):
                return jsonify(ok=False, error="AI workers must register over the private Tailscale network."), 403
        except ValueError:
            return jsonify(ok=False, error="Invalid private AI worker address."), 403
        payload = request.get_json(silent=True) or {}
        try:
            cpu_percent = max(0.0, min(100.0, float(payload.get("cpu_percent", 100))))
            memory_available_mb = max(0, min(1048576, int(payload.get("memory_available_mb", 0))))
            cpu_cores = max(1, min(256, int(payload.get("cpu_cores", 1))))
        except (TypeError, ValueError):
            return jsonify(ok=False, error="Invalid AI worker resource report."), 400
        record = {
            "instance_id": instance_id,
            "ip": str(worker_ip),
            "model": str(payload.get("model") or "qwen3:1.7b")[:100],
            "cpu_cores": cpu_cores,
            "cpu_percent": cpu_percent,
            "memory_available_mb": memory_available_mb,
            "capacity": bool(payload.get("capacity")) and cpu_percent < 90 and memory_available_mb >= 1800,
            "updated": time.time(),
        }
        with _AI_WORKER_LOCK:
            _AI_WORKERS[instance_id] = record
        return jsonify(ok=True, registered=True, capacity=record["capacity"], expires_in=90)

    @app.post("/api/v1/ai/chat/stream/<instance_id>")
    def umn_ai_chat_stream(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode = access["mode"]
        provider_slot = access["provider_slot"]
        providers = [x for x in _provider_configs() if x["slot"] == provider_slot] if mode == "cloud" else []
        local_enabled = mode == "local" and os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        if not providers and not local_enabled and not _active_ai_workers():
            return jsonify(ok=False, error="Asistentul AI nu are niciun furnizor activ în DASHBIRD Admin."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            return jsonify(ok=False, error="Conversația este invalidă sau prea lungă."), 400
        safe, total = [], 0
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
                return jsonify(ok=False, error="Mesaj invalid."), 400
            content = item.get("content")
            if not isinstance(content, str) or not content.strip() or len(content) > 8000:
                return jsonify(ok=False, error="Mesaj invalid."), 400
            total += len(content); safe.append({"role": item["role"], "content": content})
        if total > 24000:
            return jsonify(ok=False, error="Conversația depășește limita permisă."), 413
        context = payload.get("context", {})
        if not isinstance(context, dict): context = {}
        chat_id = str(payload.get("chat_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9_-]{12,80}", chat_id):
            return jsonify(ok=False, error="ID conversație invalid."), 400
        cache_key = instance_id + ":" + chat_id
        with _AI_CONTEXT_LOCK:
            cached = _AI_CONTEXT_CACHE.get(cache_key)
            if context:
                _AI_CONTEXT_CACHE[cache_key] = {"context": context, "updated": time.time()}
                cached = _AI_CONTEXT_CACHE[cache_key]
            elif cached and time.time() - cached.get("updated", 0) < 86400:
                context = cached.get("context", {})
            else:
                context = {}
            for key, value in list(_AI_CONTEXT_CACHE.items()):
                if time.time() - value.get("updated", 0) > 86400: _AI_CONTEXT_CACHE.pop(key, None)
        mailbox = load_mailboxes().get("mailboxes", {}).get(account_id, {})
        context["owner_mailbox"] = {"active": isinstance(mailbox, dict) and mailbox.get("status") == "active",
            "address": (mailbox.get("selected_email") or mailbox.get("email")) if isinstance(mailbox, dict) else None}
        safe_context = json.dumps(context, ensure_ascii=False)[:12000]
        # Keep the prompt lean: live sanitized instance context and the system prompt
        # provide the needed context without re-reading/injecting bulky README files.
        context_bundle = safe_context
        if context_bundle.strip():
            safe.insert(0, {"role":"user","content":"Context tehnic sigur UMN: " + context_bundle})
        def events():
            raw = ""
            token_started = False
            deadline = time.monotonic() + 600
            failures = []
            for index, entry in enumerate(providers):
                if time.monotonic() >= deadline - 12:
                    break
                try:
                    remaining = max(1.0, deadline - time.monotonic())
                    per_provider_timeout = max(7.0, min(22.0, remaining / max(1, len(providers) - index + 2)))
                    provider_deadline = min(deadline - 10, time.monotonic() + per_provider_timeout)
                    for delta in _provider_stream(entry, safe, provider_deadline):
                        if delta:
                            token_started = True
                            raw += delta
                            yield "event: delta\ndata: " + json.dumps({"text": delta}, ensure_ascii=True) + "\n\n"
                    answer = _apply_action_intent(_parse_answer(raw), safe)
                    yield "event: done\ndata: " + json.dumps({"ok": True, "provider": entry["provider"], **answer}, ensure_ascii=True) + "\n\n"
                    return
                except Exception as exc:
                    message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                    app.logger.warning("UMN AI provider failed before completion (%s): %s", entry["provider"], message)
                    if token_started:
                        yield "event: error\ndata: " + json.dumps({"error": message}, ensure_ascii=True) + "\n\n"
                        return
                    failures.append(entry["provider"] + ": " + message)

            workers = _active_ai_workers() if mode == "local" else []
            local_model = os.environ.get("UMN_OLLAMA_MODEL", "qwen3:4b")
            if mode == "local":
                _prepare_local_optimizers(local_model)
            if local_enabled and time.monotonic() < deadline - 4:
                try:
                    model = local_model
                    threads = max(1, min(4, (os.cpu_count() or 2) - 1))
                    for delta in _stream_ollama("http://127.0.0.1:11434", model, safe, deadline, num_threads=threads):
                        if delta:
                            token_started = True
                            raw += delta
                            yield "event: delta\ndata: " + json.dumps({"text": delta}, ensure_ascii=True) + "\n\n"
                    answer = _apply_action_intent(_parse_answer(raw), safe)
                    yield "event: done\ndata: " + json.dumps({"ok": True, "provider": "Ollama (DASHBIRD Admin)", **answer}, ensure_ascii=True) + "\n\n"
                    return
                except Exception as exc:
                    if token_started:
                        yield "event: error\ndata: " + json.dumps({"error": str(exc)[:500]}, ensure_ascii=True) + "\n\n"
                        return
                    failures.append("Ollama Admin: " + str(exc)[:300])

            if workers and time.monotonic() < deadline - 8:
                worker = workers.pop(0)
                try:
                    for delta in _stream_ollama("http://" + worker["ip"] + ":11434",
                                                worker["model"], safe, deadline, num_threads=max(1, min(3, int(worker.get("cpu_cores", 2)) - 1))):
                        if delta:
                            token_started = True
                            raw += delta
                            yield "event: delta\ndata: " + json.dumps({"text": delta}, ensure_ascii=True) + "\n\n"
                    answer = _apply_action_intent(_parse_answer(raw), safe)
                    yield "event: done\ndata: " + json.dumps({"ok": True, "provider": "Ollama (Hosting worker)", **answer}, ensure_ascii=True) + "\n\n"
                    return
                except Exception as exc:
                    if token_started:
                        yield "event: error\ndata: " + json.dumps({"error": str(exc)[:500]}, ensure_ascii=True) + "\n\n"
                        return
                    failures.append("Ollama Hosting worker: " + str(exc)[:300])

            for worker in workers:
                if time.monotonic() >= deadline - 2:
                    break
                try:
                    for delta in _stream_ollama("http://" + worker["ip"] + ":11434",
                                                worker["model"], safe, deadline, num_threads=1):
                        if delta:
                            token_started = True
                            raw += delta
                            yield "event: delta\ndata: " + json.dumps({"text": delta}, ensure_ascii=True) + "\n\n"
                    answer = _apply_action_intent(_parse_answer(raw), safe)
                    yield "event: done\ndata: " + json.dumps({"ok": True, "provider": "Ollama (Hosting worker)", **answer}, ensure_ascii=True) + "\n\n"
                    return
                except Exception as exc:
                    if token_started:
                        yield "event: error\ndata: " + json.dumps({"error": str(exc)[:500]}, ensure_ascii=True) + "\n\n"
                        return
                    failures.append("Ollama Hosting worker: " + str(exc)[:300])

            summary = "Nu a fost disponibil niciun motor AI. " + " | ".join(failures[-5:])
            yield "event: error\ndata: " + json.dumps({"error": summary[:1800]}, ensure_ascii=True) + "\n\n"
        return Response(stream_with_context(events()), content_type="text/event-stream; charset=utf-8",
                        headers={"Cache-Control":"no-cache, no-transform","X-Accel-Buffering":"no","Connection":"keep-alive"})

    @app.post("/api/v1/ai/chat/<instance_id>")
    def umn_ai_chat(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode = access["mode"]
        provider_slot = access["provider_slot"]
        providers = [x for x in _provider_configs() if x["slot"] == provider_slot] if mode == "cloud" else []
        local_enabled = mode == "local" and os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        if not providers and not local_enabled and not _active_ai_workers():
            return jsonify(ok=False, error="Asistentul AI nu are niciun furnizor activ în DASHBIRD Admin."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            return jsonify(ok=False, error="Conversația este invalidă sau prea lungă."), 400
        safe = []
        total = 0
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
                return jsonify(ok=False, error="Mesaj invalid în conversație."), 400
            content = item.get("content")
            if not isinstance(content, str) or not content.strip() or len(content) > 8000:
                return jsonify(ok=False, error="Mesajul trebuie să conțină între 1 și 8000 de caractere."), 400
            total += len(content)
            safe.append({"role":item["role"],"content":content})
        if total > 24000:
            return jsonify(ok=False, error="Conversația depășește limita permisă."), 413
        context = payload.get("context", {})
        if not isinstance(context, dict):
            context = {}
        mailbox = load_mailboxes().get("mailboxes", {}).get(account_id, {})
        context["owner_mailbox"] = {
            "active": isinstance(mailbox, dict) and mailbox.get("status") == "active",
            "address": (mailbox.get("selected_email") or mailbox.get("email")) if isinstance(mailbox, dict) else None,
        }
        # The runner sends only sanitized, current-session information.
        safe_context = json.dumps(context, ensure_ascii=False)[:12000]
        admin_docs = []
        root = Path(__file__).resolve().parent.parent
        for doc in (root / "README.md", root / "docs" / "README.md"):
            try:
                lines = doc.read_text(encoding="utf-8")[:9000].splitlines()
                lines = [line for line in lines if not re.search(r"(?i)(api[_ -]?key|password|secret|private key|token=|bearer )", line)]
                admin_docs.append(doc.name + ":\n" + "\n".join(lines)[:7000])
            except Exception:
                pass
        safe.insert(0, {"role":"user","content":"Context sigur și actual al instanței UMN (datele private și secretele au fost eliminate): " + safe_context + "\n\nDASHBIRD Admin documentation (sanitized):\n" + "\n\n".join(admin_docs)[:10000]})
        failures = []
        deadline = time.monotonic() + 600
        for index, entry in enumerate(providers):
            if time.monotonic() >= deadline - 8:
                break
            try:
                remaining = max(1.0, deadline - time.monotonic())
                provider_deadline = min(deadline - 4, time.monotonic() + max(7.0, min(22.0, remaining / max(1, len(providers) - index + 2))))
                answer = _parse_answer("".join(_provider_stream(entry, safe, provider_deadline)))
                return jsonify(ok=True, provider=entry["provider"], **answer)
            except Exception as exc:
                message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                failures.append(entry["provider"] + ": " + message)
        local_model = os.environ.get("UMN_OLLAMA_MODEL", "qwen3:4b")
        if mode == "local":
            _prepare_local_optimizers(local_model)
        if local_enabled and time.monotonic() < deadline - 3:
            try:
                model = local_model
                response = requests.post("http://127.0.0.1:11434/api/chat",
                    json={"model": model, "stream": False, "format": "json", "think": False, "keep_alive": "30m",
                          "messages": [{"role": "system", "content": _SYSTEM_PROMPT}] + safe,
                          "options": {"temperature": 0.2, "num_ctx": 3072, "num_predict": 700, "num_thread": max(1, min(4, os.cpu_count() or 2))}},
                    timeout=(5, 600))
                data = response.json()
                if not response.ok:
                    raise RuntimeError(str(data.get("error") or "Ollama HTTP " + str(response.status_code)))
                answer = _apply_action_intent(_parse_answer(data.get("message", {}).get("content", "")), safe)
                return jsonify(ok=True, provider="Ollama (DASHBIRD Admin)", **answer)
            except Exception as exc:
                failures.append("Ollama Admin: " + str(exc)[:400])
        for worker in (_active_ai_workers() if mode == "local" else []):
            try:
                response = requests.post("http://" + worker["ip"] + ":11434/api/chat",
                    json={"model": worker["model"], "stream": False, "format": "json",
                          "messages": [{"role": "system", "content": _SYSTEM_PROMPT}] + safe,
                          "options": {"temperature": 0.2, "num_ctx": 2048, "num_predict": 1000, "num_thread": 1}},
                    timeout=(4, max(5, min(45, deadline - time.monotonic()))))
                data = response.json()
                if not response.ok:
                    raise RuntimeError(str(data.get("error") or "Ollama worker HTTP " + str(response.status_code)))
                answer = _parse_answer(data.get("message", {}).get("content", ""))
                return jsonify(ok=True, provider="Ollama (Hosting worker)", **answer)
            except Exception as exc:
                failures.append("Ollama Hosting worker: " + str(exc)[:300])
        detail = " | ".join(failures[-5:]) or "No AI backend is configured."
        app.logger.warning("UMN AI synchronous request failed: %s", detail[:1200])
        return jsonify(ok=False, error=detail[:1800]), 502

    @app.post("/api/v1/ai/mail/<instance_id>")
    def umn_ai_send_mail(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False,error="Invalid UMN instance identity."),400
        remote_ip=require_tag("tag:umn-instance")
        account_id=owner_mailbox_context(instance_id,remote_ip)
        payload=request.get_json(silent=True) or {}
        subject=str(payload.get("subject") or "").strip()
        body=str(payload.get("body") or "")
        raw_to=payload.get("to")
        if not isinstance(raw_to,(str,list)):
            return jsonify(ok=False,error="Destinatar invalid."),400
        recipients=[x.strip() for x in (raw_to if isinstance(raw_to,list) else re.split(r"[,;]",raw_to)) if str(x).strip()]
        if not recipients or len(recipients)>10:
            return jsonify(ok=False,error="Adaugă între 1 și 10 destinatari."),400
        if any(not re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?",x) for x in recipients):
            return jsonify(ok=False,error="Unul dintre destinatari nu are o adresă de e-mail validă."),400
        if not subject or len(subject)>200 or "\r" in subject or "\n" in subject:
            return jsonify(ok=False,error="Subiectul trebuie să aibă 1–200 de caractere și să nu conțină linii noi."),400
        if not body.strip() or len(body)>30000:
            return jsonify(ok=False,error="Mesajul trebuie să conțină între 1 și 30000 de caractere."),400
        mailboxes=load_mailboxes().get("mailboxes",{})
        entry=mailboxes.get(account_id)
        if not isinstance(entry,dict) or entry.get("status")!="active":
            return jsonify(ok=False,error="Activează mai întâi căsuța UMN Mail a contului Owner."),409
        try:
            password=decrypt_mail_password(str(entry.get("password_ciphertext","")))
            login_address=str(entry.get("email") or "").strip().lower()
            sender=str(entry.get("selected_email") or login_address).strip().lower()
            if not password or not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail\.umn\.internal",login_address):
                raise RuntimeError("Credențialele căsuței UMN Mail nu sunt valide.")
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail\.umn\.internal",sender):
                sender=login_address
            message=EmailMessage()
            message["Subject"]=subject
            message["From"]=sender
            message["To"]=", ".join(recipients)
            message["Reply-To"]=sender
            message["X-UMN-Instance"]=instance_id
            message.set_content(body)
            with smtplib.SMTP_SSL("127.0.0.1",465,context=ssl._create_unverified_context(),timeout=25) as smtp:
                smtp.ehlo()
                smtp.login(login_address,password)
                refused=smtp.sendmail(sender,recipients,message.as_bytes())
                if refused:
                    raise RuntimeError("Stalwart a refuzat destinatarii: "+", ".join(sorted(refused.keys())))
            return jsonify(ok=True,sent=True,from_address=sender,recipients=recipients,
                           message="Mesajul a fost acceptat de serverul UMN Mail pentru livrare.")
        except Exception as exc:
            app.logger.warning("UMN owner mail submission failed for instance %s: %s",instance_id,str(exc)[:400])
            return jsonify(ok=False,error=str(exc)[:500]),502
