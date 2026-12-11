"""UMN Admin-side AI gateway.

Provider credentials stay exclusively on the Admin node. Minecraft Hosting
receives only short-lived, authenticated responses and never receives API keys.
"""
import json
import html
import hashlib
import hmac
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
from requests.adapters import HTTPAdapter
from flask import Response, abort, jsonify, redirect, request, session, stream_with_context

PROVIDERS = {"ChatGPT", "Gemini", "Claude", "Grok"}
_RATE_LOCK = threading.RLock()
_RATE_BUCKETS = {}
_AI_CONTEXT_LOCK = threading.RLock()
_AI_CONTEXT_CACHE = {}
_AI_ACCESS_LOCK = threading.RLock()
_AI_ACCESS_TOKENS = {}
_AI_BILLING_PAGE_HANDOFF_LOCK = threading.RLock()
_AI_BILLING_PAGE_HANDOFFS = {}
_AI_HTTP_ADAPTER = HTTPAdapter(pool_connections=16, pool_maxsize=32, max_retries=0, pool_block=False)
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


def _ordered_provider_configs(mode, preferred_slot):
    """Cloud mode tries the selected slot first, then every other configured slot."""
    if str(mode) != "cloud":
        return []
    configured = _provider_configs()
    preferred = next((item for item in configured if item["slot"] == int(preferred_slot)), None)
    if not preferred:
        return []
    return [preferred] + [item for item in configured if item["slot"] != int(preferred_slot)]


def _provider_slots():
    configured = {item["slot"]: item["provider"] for item in _provider_configs()}
    return [{"slot": slot, "configured": slot in configured,
             "provider": configured.get(slot)} for slot in range(1, 11)]


def _ai_http_post(url, *, headers=None, json=None, timeout=None, stream=False):
    """Send through urllib3's thread-safe persistent connection pool (HTTP keep-alive)."""
    request_headers = {"Connection": "keep-alive", "Accept-Encoding": "identity",
                       "User-Agent": "UMN-AI/1.0"}
    request_headers.update(headers or {})
    prepared = requests.Request("POST", url, headers=request_headers, json=json).prepare()
    return _AI_HTTP_ADAPTER.send(prepared, stream=stream, timeout=timeout,
                                 verify=True, cert=None, proxies={})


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
        with _ai_http_post(url, headers={"x-goog-api-key": api_key}, json=body,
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
        with _ai_http_post(url, headers={"Authorization": "Bearer " + api_key,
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
    with _ai_http_post("https://api.anthropic.com/v1/messages",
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
            if cancel_event is not None and cancel_event.is_set():
                return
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


def _admin_cpu_pressure():
    try:
        with open("/proc/loadavg", "r", encoding="ascii") as stream:
            load = float(stream.read().split()[0])
        return load / max(1, os.cpu_count() or 1) >= 0.80
    except Exception:
        return False


def _stream_llama_cpp(base_url, model, messages, deadline, num_threads=2, cancel_event=None, response_holder=None, diagnostics=None):
    """Stream llama.cpp deltas and expose prompt/transport timings without buffering."""
    diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
    started = time.monotonic()
    diagnostics.update({"transport": "Admin loopback", "request_started_monotonic": started})
    if cancel_event is not None and cancel_event.is_set():
        return
    timeout = (1, max(30, min(600, deadline - time.monotonic())))
    body = {
        "model": model,
        "messages": [{"role": "system", "content": _SYSTEM_PROMPT}] + messages,
        "stream": True,
        "temperature": 0.2,
        "max_tokens": 700,
        "response_format": {"type": "json_object"},
        "return_progress": True,
        "timings_per_token": True,
        "cache_prompt": True,
    }
    connect_started = time.monotonic()
    with _ai_http_post(base_url.rstrip("/") + "/v1/chat/completions", json=body,
                       headers={"Content-Type": "application/json", "Accept": "text/event-stream",
                                "Accept-Encoding": "identity", "Connection": "keep-alive"},
                       timeout=timeout, stream=True) as upstream:
        connected = time.monotonic()
        diagnostics["upstream_connect_seconds"] = round(connected - connect_started, 4)
        if response_holder is not None:
            response_holder["response"] = upstream
        if cancel_event is not None and cancel_event.is_set():
            upstream.close()
            return
        if not upstream.ok:
            try:
                data = upstream.json()
            except Exception:
                data = {"error": {"message": "llama-server HTTP " + str(upstream.status_code)}}
            diagnostics["http_status"] = int(upstream.status_code)
            raise RuntimeError(_error_text(data, upstream.status_code))
        upstream.encoding = "utf-8"
        for line in upstream.iter_lines(chunk_size=1, decode_unicode=True):
            if cancel_event is not None and cancel_event.is_set():
                upstream.close()
                return
            now = time.monotonic()
            if now > deadline:
                diagnostics["deadline_exceeded"] = True
                raise requests.Timeout("llama.cpp exceeded the UMN AI request deadline.")
            if not line or not line.startswith("data:"):
                continue
            if "first_sse_data_seconds" not in diagnostics:
                diagnostics["first_sse_data_seconds"] = round(now - started, 4)
            value = line[5:].strip()
            if value == "[DONE]":
                diagnostics["total_stream_seconds"] = round(time.monotonic() - started, 4)
                break
            try:
                packet = json.loads(value)
            except Exception:
                continue
            progress = packet.get("prompt_progress")
            if isinstance(progress, dict):
                diagnostics["prompt_progress"] = {
                    "total": int(progress.get("total", 0) or 0),
                    "cache": int(progress.get("cache", 0) or 0),
                    "processed": int(progress.get("processed", 0) or 0),
                    "time_ms": int(progress.get("time_ms", 0) or 0),
                }
                yield ("progress", dict(diagnostics["prompt_progress"]))
            timings = packet.get("timings")
            if isinstance(timings, dict):
                diagnostics["llama_timings"] = {
                    key: timings.get(key) for key in (
                        "prompt_n", "prompt_ms", "prompt_per_token_ms", "prompt_per_second",
                        "predicted_n", "predicted_ms", "predicted_per_token_ms", "predicted_per_second"
                    ) if key in timings
                }
            if isinstance(packet.get("error"), dict):
                raise RuntimeError(_error_text(packet, 502))
            choices = packet.get("choices") or []
            delta = (choices[0].get("delta") or {}).get("content") if choices else ""
            if delta:
                if "first_token_seconds" not in diagnostics:
                    diagnostics["first_token_seconds"] = round(time.monotonic() - started, 4)
                diagnostics["output_chunks"] = int(diagnostics.get("output_chunks", 0)) + 1
                yield ("delta", str(delta))
    diagnostics["total_stream_seconds"] = round(time.monotonic() - started, 4)



def _stream_local_pool(messages, deadline, local_enabled, diagnostics=None):
    """Stream local inference exclusively from llama.cpp hosted on Admin."""
    if not local_enabled:
        yield ("error", "DASHBIRD Admin", "Motorul local llama.cpp din Admin nu este activ.")
        return
    name = "llama.cpp (DASHBIRD Admin)"
    try:
        cores = os.cpu_count() or 2
        threads = max(1, min(4, int(round(cores * 0.8))))
        model = os.environ.get("UMN_LLAMA_MODEL", "qwen3:4b")
        for kind, value in _stream_llama_cpp(
                "http://127.0.0.1:11434", model, messages, deadline,
                num_threads=threads, diagnostics=diagnostics):
            if kind == "progress":
                yield ("progress", name, value)
            else:
                yield ("delta", name, value)
        yield ("done", name, None)
    except Exception as exc:
        yield ("error", name, str(exc)[:500])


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


_AI_USAGE_PATH = Path(__file__).resolve().parent.parent / "database" / "ai-usage.json"
_AI_USAGE_ATOMIC_JSON = None
_AI_USAGE_PERSIST_PATHS = None
_AI_USAGE_LOCK = threading.RLock()
_AI_USAGE_DEFAULT_LIMITS = {"messages": 200, "tokens": 200000, "processing_seconds": 12000}


def _ai_usage_period(now=None):
    value = time.gmtime(now if now is not None else time.time())
    return time.strftime("%Y-%m", value)


def _ai_usage_reset_at(period=None):
    year, month = (period or _ai_usage_period()).split("-")
    year, month = int(year), int(month)
    if month == 12:
        year, month = year + 1, 1
    else:
        month += 1
    return time.strftime("%Y-%m-%dT00:00:00Z", time.gmtime(time.mktime((year, month, 1, 0, 0, 0, 0, 0, 0))))


def _ai_usage_estimate_tokens(messages):
    """Conservative, provider-neutral token estimate used for fair quota enforcement."""
    total = 0
    for item in messages if isinstance(messages, list) else []:
        if isinstance(item, dict):
            total += len(str(item.get("content") or "").encode("utf-8"))
    return max(1, (total + 3) // 4)


def _ai_usage_load():
    try:
        value = json.loads(_AI_USAGE_PATH.read_text(encoding="utf-8"))
        if isinstance(value, dict) and isinstance(value.get("accounts"), dict):
            value.setdefault("audit", [])
            return value
    except (OSError, ValueError, TypeError):
        pass
    return {"schema_version": 1, "accounts": {}, "audit": []}


def _ai_usage_save(store, message="UMN AI usage update"):
    if _AI_USAGE_ATOMIC_JSON:
        _AI_USAGE_ATOMIC_JSON(_AI_USAGE_PATH, store)
    else:
        _AI_USAGE_PATH.parent.mkdir(parents=True, exist_ok=True)
        temporary = _AI_USAGE_PATH.with_suffix(".json.tmp")
        temporary.write_text(json.dumps(store, ensure_ascii=False, indent=2), encoding="utf-8")
        temporary.replace(_AI_USAGE_PATH)
    if _AI_USAGE_PERSIST_PATHS:
        def persist():
            try:
                _AI_USAGE_PERSIST_PATHS([_AI_USAGE_PATH], message)
            except Exception:
                app.logger.exception("UMN AI usage persistence is delayed.")
        threading.Thread(target=persist, daemon=True, name="umn-ai-usage-persist").start()


def _ai_usage_recover_stale(usage):
    """Release quota reservations left behind by a crashed or restarted gateway."""
    changed = False
    now = time.time()
    for event in usage.get("events", []):
        if event.get("status") != "running":
            continue
        try:
            started = time.mktime(time.strptime(str(event.get("at") or ""), "%Y-%m-%dT%H:%M:%SZ"))
        except (TypeError, ValueError, OverflowError):
            continue
        if now - started <= 900:
            continue
        usage["reserved_tokens"] = max(0, int(usage.get("reserved_tokens", 0)) - int(event.get("reserved_tokens", 0)))
        usage["reserved_processing_seconds"] = max(
            0.0, float(usage.get("reserved_processing_seconds", 0)) - float(event.get("reserved_processing_seconds", 0)))
        usage["reserved_credits_minor"] = max(0, int(usage.get("reserved_credits_minor", 0)) - int(event.get("reserved_credits_minor", 0)))
        event.update({"status": "interrupted", "reserved_tokens": 0, "reserved_processing_seconds": 0, "reserved_credits_minor": 0,
                      "error": "Gateway restarted before the request completed."})
        changed = True
    return changed


_AI_CREDIT_UNITS = {"tokens": 100000, "messages": 100, "processing_seconds": 6000}


def _ai_credit_bundle_minor(values):
    return min((max(0, int(values.get(key, 0))) * 100) // units
               for key, units in _AI_CREDIT_UNITS.items())


def _ai_credit_cost_minor(messages, tokens, processing_seconds, free_limits):
    overages = {
        "messages": max(0, int(messages) - int(free_limits.get("messages", 0))),
        "tokens": max(0, int(tokens) - int(free_limits.get("tokens", 0))),
        "processing_seconds": max(0, int(round(processing_seconds)) - int(free_limits.get("processing_seconds", 0))),
    }
    return max((overages[key] * 100 + units - 1) // units
               for key, units in _AI_CREDIT_UNITS.items())


def _ai_effective_limits(free_limits, paid_credits_minor):
    paid = max(0, int(paid_credits_minor))
    return {key: max(0, int(free_limits.get(key, 0))) + (paid * units // 100)
            for key, units in _AI_CREDIT_UNITS.items()}


def _ai_usage_account(store, account_id, selected_period=None):
    accounts = store.setdefault("accounts", {})
    account = accounts.setdefault(str(account_id), {"limits": dict(_AI_USAGE_DEFAULT_LIMITS), "periods": {}})
    limits = account.setdefault("limits", {})
    for key, value in _AI_USAGE_DEFAULT_LIMITS.items():
        limits.setdefault(key, value)
    # Migrate the historical 100-minute default to the requested 200-minute free tier,
    # but preserve an explicit Admin reduction recorded in the quota audit.
    if int(limits.get("processing_seconds", 0) or 0) == 6000 and not any(
            item.get("account_id") == str(account_id)
            and int((item.get("after") or {}).get("processing_seconds", -1)) == 6000
            for item in store.get("audit", []) if isinstance(item, dict)):
        limits["processing_seconds"] = 12000
    account.setdefault("periods", {})
    account.setdefault("paid_credits_minor", 0)
    period = selected_period or _ai_usage_period()
    usage = account["periods"].setdefault(period, {
        "messages": 0, "input_tokens": 0, "output_tokens": 0, "tokens": 0,
        "processing_seconds": 0.0, "cpu_seconds": 0.0, "ram_peak_mb": 0.0, "daily": {}, "events": []
    })
    for key, value in (("messages", 0), ("input_tokens", 0), ("output_tokens", 0), ("tokens", 0),
                       ("processing_seconds", 0.0), ("cpu_seconds", 0.0), ("ram_peak_mb", 0.0), ("reserved_tokens", 0), ("reserved_processing_seconds", 0.0), ("reserved_credits_minor", 0), ("paid_credit_spent_minor", 0)):
        usage.setdefault(key, value)
    usage.setdefault("daily", {})
    usage.setdefault("events", [])
    if _ai_usage_recover_stale(usage):
        _ai_usage_save(store, "UMN AI usage: recover interrupted request reservations")
    return account, period, usage


def _ai_usage_summary(account_id, selected_period=None):
    with _AI_USAGE_LOCK:
        store = _ai_usage_load()
        account, period, usage = _ai_usage_account(store, account_id, selected_period)
        free_limits = {key: max(0, int(account["limits"].get(key, default)))
                       for key, default in _AI_USAGE_DEFAULT_LIMITS.items()}
        paid_balance = max(0, int(account.get("paid_credits_minor", 0)))
        paid_available = max(0, paid_balance - int(usage.get("reserved_credits_minor", 0)))
        limits = _ai_effective_limits(free_limits, paid_available)
        used = {
            "messages": int(usage.get("messages", 0)),
            "input_tokens": int(usage.get("input_tokens", 0)),
            "output_tokens": int(usage.get("output_tokens", 0)),
            "tokens": int(usage.get("tokens", 0)),
            "processing_seconds": round(float(usage.get("processing_seconds", 0)), 2),
            "cpu_seconds": round(float(usage.get("cpu_seconds", 0)), 2),
            "ram_peak_mb": round(float(usage.get("ram_peak_mb", 0)), 1),
        }
        remaining = {
            "messages": max(0, limits["messages"] - used["messages"]),
            "tokens": max(0, limits["tokens"] - used["tokens"] - int(usage.get("reserved_tokens", 0))),
            "processing_seconds": max(0, round(limits["processing_seconds"] - used["processing_seconds"] - float(usage.get("reserved_processing_seconds", 0)), 2)),
        }
        free_remaining = {
            "messages": max(0, free_limits["messages"] - used["messages"]),
            "tokens": max(0, free_limits["tokens"] - used["tokens"] - int(usage.get("reserved_tokens", 0))),
            "processing_seconds": max(0, round(free_limits["processing_seconds"] - used["processing_seconds"] - float(usage.get("reserved_processing_seconds", 0)), 2)),
        }
        exhausted = [key for key in ("messages", "tokens", "processing_seconds")
                     if used[key] >= limits[key]]
        daily = [{"date": key, **value} for key, value in sorted(usage["daily"].items())][-31:]
        credits = {
            "currency": "USD",
            "free_monthly_minor": _ai_credit_bundle_minor(free_limits),
            "free_remaining_minor": _ai_credit_bundle_minor(free_remaining),
            "purchased_balance_minor": paid_balance,
            "purchased_reserved_minor": int(usage.get("reserved_credits_minor", 0)),
            "total_remaining_minor": _ai_credit_bundle_minor(free_remaining) + paid_balance,
            "paid_spent_this_month_minor": int(usage.get("paid_credit_spent_minor", 0)),
            "rate": {"tokens_per_usd": 100000, "messages_per_usd": 100,
                     "processing_minutes_per_usd": 100, "internal_usd_to_ron": 5},
        }
        return {
            "period": period, "available_periods": sorted(set(account.get("periods", {}).keys()) | {_ai_usage_period()}, reverse=True),
            "limits": limits, "free_limits": free_limits, "used": used, "remaining": remaining,
            "reserved": {"tokens": int(usage.get("reserved_tokens", 0)),
                         "processing_seconds": round(float(usage.get("reserved_processing_seconds", 0)), 2),
                         "credits_minor": int(usage.get("reserved_credits_minor", 0))},
            "credits": credits,
            "exhausted": exhausted, "reset_at": _ai_usage_reset_at(period),
            "daily": daily, "events": list(reversed(usage["events"][-100:])),
            "audit": [dict(item) for item in reversed(store.get("audit", []))
                      if item.get("account_id") == str(account_id)][:50],
        }



def _ai_usage_begin(account_id, messages, mode, provider_slot):
    input_tokens = _ai_usage_estimate_tokens(messages)
    with _AI_USAGE_LOCK:
        store = _ai_usage_load()
        account, period, usage = _ai_usage_account(store, account_id)
        free_limits = account["limits"]
        paid_balance = max(0, int(account.get("paid_credits_minor", 0)))
        reserved_credit_total = max(0, int(usage.get("reserved_credits_minor", 0)))
        effective = _ai_effective_limits(free_limits, max(0, paid_balance - reserved_credit_total))
        if int(usage["messages"]) + 1 > int(effective["messages"]):
            return None, "Ai atins limita lunară de mesaje și creditele disponibile."
        token_available = int(effective["tokens"]) - int(usage["tokens"]) - int(usage.get("reserved_tokens", 0)) - input_tokens
        if token_available < 1:
            return None, "Ai atins limita lunară de tokenuri și creditele disponibile."
        remaining_seconds = float(effective["processing_seconds"]) - float(usage["processing_seconds"]) - float(usage.get("reserved_processing_seconds", 0))
        if remaining_seconds <= 0:
            return None, "Ai atins limita lunară de procesare și creditele disponibile."
        reserved_output_tokens = min(1400, token_available)
        reserved_processing_seconds = min(600.0, remaining_seconds)
        projected_cost = _ai_credit_cost_minor(
            int(usage["messages"]) + 1,
            int(usage["tokens"]) + int(usage.get("reserved_tokens", 0)) + input_tokens + reserved_output_tokens,
            float(usage["processing_seconds"]) + float(usage.get("reserved_processing_seconds", 0)) + reserved_processing_seconds,
            free_limits,
        )
        spent = int(usage.get("paid_credit_spent_minor", 0))
        reserved_credit = max(0, projected_cost - spent - reserved_credit_total)
        if projected_cost - spent > paid_balance:
            return None, "Creditele AI disponibile nu acoperă această solicitare. Cumpără credite suplimentare."
        now = time.time()
        event_id = secrets.token_hex(12)
        usage["messages"] += 1
        usage["input_tokens"] += input_tokens
        usage["tokens"] += input_tokens
        usage["reserved_tokens"] = int(usage.get("reserved_tokens", 0)) + reserved_output_tokens
        usage["reserved_processing_seconds"] = float(usage.get("reserved_processing_seconds", 0)) + reserved_processing_seconds
        usage["reserved_credits_minor"] = reserved_credit_total + reserved_credit
        day = time.strftime("%Y-%m-%d", time.gmtime(now))
        daily = usage["daily"].setdefault(day, {"messages": 0, "tokens": 0, "processing_seconds": 0.0})
        daily["messages"] = int(daily.get("messages", 0)) + 1
        daily["tokens"] = int(daily.get("tokens", 0)) + input_tokens
        usage["events"].append({
            "id": event_id, "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "mode": str(mode), "provider_slot": int(provider_slot), "status": "running",
            "input_tokens": input_tokens, "output_tokens": 0, "processing_seconds": 0.0,
            "reserved_tokens": reserved_output_tokens, "reserved_processing_seconds": reserved_processing_seconds,
            "reserved_credits_minor": reserved_credit,
        })
        usage["events"] = usage["events"][-200:]
        _ai_usage_save(store, "UMN AI usage: request started")
        context = {
            "account_id": str(account_id), "period": period, "event_id": event_id,
            "input_tokens": input_tokens, "output_budget": reserved_output_tokens, "reserved_output_tokens": reserved_output_tokens,
            "reserved_processing_seconds": reserved_processing_seconds, "reserved_credits_minor": reserved_credit,
            "started": time.monotonic(), "cpu_started": time.process_time(),
            "remaining_seconds": reserved_processing_seconds, "day": day, "mode": str(mode),
        }
        return context, None



def _ai_usage_output_allowed(context, output_text):
    output_tokens = _ai_usage_estimate_tokens([{"content": output_text}]) if output_text else 0
    return output_tokens <= int(context.get("output_budget", 0)), output_tokens


def _ai_usage_finish(context, output_text, provider, success, error=None, diagnostics=None):
    if not context:
        return
    output_tokens = _ai_usage_estimate_tokens([{"content": output_text}]) if output_text else 0
    output_tokens = min(output_tokens, int(context.get("output_budget", output_tokens)))
    duration = max(0.0, time.monotonic() - context["started"])
    cpu_seconds = max(0.0, time.process_time() - context["cpu_started"])
    try:
        import resource
        ram_peak_mb = round(float(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss) / 1024.0, 1)
    except Exception:
        ram_peak_mb = 0.0
    with _AI_USAGE_LOCK:
        store = _ai_usage_load()
        account = store.setdefault("accounts", {}).setdefault(context["account_id"], {
            "limits": dict(_AI_USAGE_DEFAULT_LIMITS), "periods": {}})
        account.setdefault("paid_credits_minor", 0)
        usage = account.setdefault("periods", {}).setdefault(context["period"], {
            "messages": 0, "input_tokens": 0, "output_tokens": 0, "tokens": 0,
            "processing_seconds": 0.0, "cpu_seconds": 0.0, "ram_peak_mb": 0.0, "daily": {}, "events": []})
        usage.setdefault("reserved_credits_minor", 0)
        usage.setdefault("paid_credit_spent_minor", 0)
        usage["reserved_tokens"] = max(0, int(usage.get("reserved_tokens", 0)) - int(context.get("reserved_output_tokens", 0)))
        usage["reserved_processing_seconds"] = max(0.0, float(usage.get("reserved_processing_seconds", 0)) - float(context.get("reserved_processing_seconds", 0)))
        usage["reserved_credits_minor"] = max(0, int(usage.get("reserved_credits_minor", 0)) - int(context.get("reserved_credits_minor", 0)))
        usage["output_tokens"] = int(usage.get("output_tokens", 0)) + output_tokens
        usage["tokens"] = int(usage.get("tokens", 0)) + output_tokens
        usage["processing_seconds"] = round(float(usage.get("processing_seconds", 0)) + duration, 2)
        usage["cpu_seconds"] = round(float(usage.get("cpu_seconds", 0)) + cpu_seconds, 2)
        usage["ram_peak_mb"] = max(float(usage.get("ram_peak_mb", 0)), ram_peak_mb)
        previous_paid_spend = int(usage.get("paid_credit_spent_minor", 0))
        actual_paid_spend = _ai_credit_cost_minor(
            int(usage.get("messages", 0)), int(usage.get("tokens", 0)),
            float(usage.get("processing_seconds", 0)), account.get("limits", _AI_USAGE_DEFAULT_LIMITS))
        credit_charge = max(0, actual_paid_spend - previous_paid_spend)
        credit_charge = min(credit_charge, max(0, int(account.get("paid_credits_minor", 0))))
        account["paid_credits_minor"] = max(0, int(account.get("paid_credits_minor", 0)) - credit_charge)
        usage["paid_credit_spent_minor"] = max(previous_paid_spend, actual_paid_spend)
        daily = usage.setdefault("daily", {}).setdefault(context["day"], {
            "messages": 0, "tokens": 0, "processing_seconds": 0.0})
        daily["tokens"] = int(daily.get("tokens", 0)) + output_tokens
        daily["processing_seconds"] = round(float(daily.get("processing_seconds", 0)) + duration, 2)
        for event in usage.setdefault("events", []):
            if event.get("id") == context["event_id"]:
                event.update({
                    "status": "completed" if success else "failed",
                    "provider": str(provider or "unavailable")[:80],
                    "output_tokens": output_tokens,
                    "reserved_tokens": 0, "reserved_processing_seconds": 0, "reserved_credits_minor": 0,
                    "paid_credit_charge_minor": credit_charge,
                    "processing_seconds": round(duration, 2),
                    "cpu_seconds": round(cpu_seconds, 2),
                    "ram_peak_mb": ram_peak_mb,
                    "runner": ("Hosting worker" if "Hosting worker" in str(provider) else ("DASHBIRD Admin" if "llama.cpp" in str(provider) else ("Unavailable" if str(provider) == "unavailable" else "Cloud provider"))),
                    "gateway_cpu_seconds": cpu_seconds,
                    "inference_timings": dict(diagnostics or {}),
                    "error": str(error or "")[:240],
                })
                break
        _ai_usage_save(store, "UMN AI usage: request completed")


def _ai_usage_admin_accounts(load_registry, load_mailboxes):
    registry = load_registry() if load_registry else {}
    instances = registry.get("instances", {}) if isinstance(registry, dict) else {}
    mailboxes = load_mailboxes().get("mailboxes", {}) if load_mailboxes else {}
    found = {}
    for instance_id, item in instances.items():
        if not isinstance(item, dict):
            continue
        account_id = str(item.get("account_id") or "").strip()
        if not account_id or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
            continue
        entry = found.setdefault(account_id, {"account_id": account_id, "login": "", "instances": []})
        entry["login"] = str(item.get("account_login") or item.get("account") or entry["login"])[:100]
        entry["instances"].append(str(instance_id))
    for account_id, mailbox in mailboxes.items():
        if account_id == "__admin_mailbox__" or not isinstance(mailbox, dict):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", str(account_id)):
            continue
        entry = found.setdefault(str(account_id), {"account_id": str(account_id), "login": "", "instances": []})
        entry["email"] = str(mailbox.get("selected_email") or mailbox.get("email") or "")[:160]
    return sorted(found.values(), key=lambda item: (item.get("login") or item.get("email") or item["account_id"]).casefold())



_AI_USAGE_ADMIN_PAGE = r'''<!doctype html>
<html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DASHBIRD · AI Usage</title><style>
*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#edf3ff;font:15px system-ui}.wrap{max-width:1180px;margin:26px auto;padding:18px}
a{color:#61dfd2;text-decoration:none}.muted{color:#9aabc7}.panel{background:#17243a;border:1px solid #344968;border-radius:17px;padding:18px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.metric{background:#0d192d;border:1px solid #304663;border-radius:13px;padding:14px}.metric strong{display:block;font-size:26px;margin:7px 0}.bar{height:10px;background:#263a55;border-radius:20px;overflow:hidden}.bar i{display:block;height:100%;background:linear-gradient(90deg,#35d5bd,#6c8cff);width:0}
.daily-row{display:grid;grid-template-columns:110px minmax(0,1fr);gap:12px;padding:10px 0;border-bottom:1px solid #344968}.daily-bars{display:grid;gap:6px}.daily-item{display:grid;grid-template-columns:92px minmax(40px,1fr) 92px;gap:8px;align-items:center;font-size:12px}.mini-bar{height:7px;background:#263a55;border-radius:20px;overflow:hidden}.mini-bar i{display:block;height:100%;background:linear-gradient(90deg,#35d5bd,#6c8cff)}@media(max-width:600px){.daily-row{grid-template-columns:1fr;gap:4px}.daily-item{grid-template-columns:75px minmax(30px,1fr) 70px}}
input,select{width:100%;padding:11px;margin:6px 0 12px;border:1px solid #405474;border-radius:10px;background:#0b1427;color:white}
button{padding:11px 15px;border:0;border-radius:10px;background:#587dff;color:white;font-weight:800;cursor:pointer}.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px}.entry{padding:10px 0;border-bottom:1px solid #344968;overflow-wrap:anywhere}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{text-align:left;padding:9px;border-bottom:1px solid #344968}th{color:#9aabc7}
#notice{white-space:pre-wrap;color:#9ff0d0;min-height:22px}@media(max-width:600px){.wrap{padding:9px}table{font-size:11px}td,th{padding:6px}}
</style></head><body><main class="wrap"><a href="/dashboard">← DASHBIRD</a><h1>📊 AI Usage</h1>
<p class="muted">Consum lunar per cont UMN, cote independente și modificări aplicate imediat.</p>
<section class="panel"><div class="row"><label>Cont înregistrat<select id="account"></select></label><label>Perioadă de consum<select id="period"></select></label></div><div id="accountMeta" class="muted"></div></section>
<section class="grid" id="metrics"></section>
<section class="panel"><h2>Consum zilnic · ultimele 31 zile</h2><div id="daily"></div></section>
<section class="panel"><h2>CPU optimizer readiness · 5 componente</h2><p class="muted" id="optimizerMeta">Se verifică starea componentelor…</p><div id="optimizers" class="grid"></div></section>
<section class="panel"><h2>Administrare cote</h2><p class="muted">Valorile noi se aplică imediat contului selectat.</p>
<div class="row"><label>Mesaje / lună<input id="limitMessages" type="number" min="0" max="1000000"></label>
<label>Tokenuri / lună<input id="limitTokens" type="number" min="0" max="1000000000"></label>
<label>Minute procesare / lună<input id="limitMinutes" type="number" min="0" max="525600"></label></div>
<button id="save">Salvează cotele imediat</button><div id="notice"></div></section>
<section class="panel"><h2>Istoric detaliat</h2><div style="overflow:auto"><table><thead><tr><th>Data</th><th>Mod</th><th>Motor</th><th>Tokenuri intrare</th><th>Tokenuri ieșire</th><th>Procesare</th><th>Runner</th><th>CPU gateway</th><th>RAM gateway peak</th><th>Status</th></tr></thead><tbody id="events"></tbody></table></div></section>
<section class="panel"><h2>Istoric modificări cote</h2><div style="overflow:auto"><table><thead><tr><th>Data</th><th>Administrator</th><th>Anterior</th><th>Nou</th></tr></thead><tbody id="audit"></tbody></table></div></section>
</main><script>
const csrf=__CSRF__,account=document.getElementById('account'),periodSelect=document.getElementById('period');let accounts=[];
async function call(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body?JSON.stringify({...body,csrf}):undefined,cache:'no-store'});const d=await r.json();if(!r.ok||d.ok===false)throw Error(d.error||'Cererea a eșuat');return d}
function el(tag,cls,txt){const n=document.createElement(tag);if(cls)n.className=cls;if(txt!==undefined)n.textContent=txt;return n}
function metric(label,used,limit,unit){const card=el('div','metric');card.append(el('span','muted',label));card.append(el('strong','',limit?String(used)+' / '+String(limit):String(used)));card.append(el('span','muted',unit));if(typeof limit==='number'&&limit>0){const bar=el('div','bar');const fill=el('i');fill.style.width=Math.min(100,used/limit*100)+'%';bar.append(fill);card.append(bar)}return card}
function fmt(v){return new Intl.NumberFormat('ro-RO').format(v||0)}
async function loadUsage(){const id=account.value;if(!id)return;const selected=periodSelect.value;const query=selected?'?period='+encodeURIComponent(selected):'';const d=await call('/dashboard/ai-usage/account/'+encodeURIComponent(id)+query);const u=d.usage;const periods=u.available_periods||[u.period];const wanted=selected||u.period;periodSelect.replaceChildren();for(const p of periods)periodSelect.add(new Option(p,p));periodSelect.value=periods.includes(wanted)?wanted:u.period;document.getElementById('accountMeta').textContent='Cont: '+id+' · Perioadă: '+u.period+' · Resetare: '+new Date(u.reset_at).toLocaleString('ro-RO');
const m=document.getElementById('metrics');m.replaceChildren(metric('Mesaje',u.used.messages,u.limits.messages,'mesaje'),metric('Tokenuri estimate',u.used.tokens,u.limits.tokens,'tokenuri'),metric('Procesare',Math.round(u.used.processing_seconds/60*10)/10,Math.round(u.limits.processing_seconds/60),'minute'),metric('CPU Python',u.used.cpu_seconds.toFixed(1),null,'secunde CPU în procesul gateway'),metric('RAM gateway peak',u.used.ram_peak_mb.toFixed(1),null,'MB RSS maxim proces Admin'));
const free=u.free_limits||u.limits;document.getElementById('limitMessages').value=free.messages;document.getElementById('limitTokens').value=free.tokens;document.getElementById('limitMinutes').value=Math.round(free.processing_seconds/60);
const daily=document.getElementById('daily');daily.replaceChildren();const maxMessages=Math.max(1,...u.daily.map(x=>Number(x.messages||0))),maxTokens=Math.max(1,...u.daily.map(x=>Number(x.tokens||0))),maxSeconds=Math.max(1,...u.daily.map(x=>Number(x.processing_seconds||0)));for(const day of u.daily){const row=el('div','daily-row');row.append(el('strong','',day.date));const bars=el('div','daily-bars');for(const [label,value,max,unit] of [['Mesaje',Number(day.messages||0),maxMessages,''],['Tokenuri',Number(day.tokens||0),maxTokens,''],['Timp',Number(day.processing_seconds||0),maxSeconds,'s']]){const item=el('div','daily-item');item.append(el('span','muted',label));const track=el('div','mini-bar');const fill=el('i');fill.style.width=Math.min(100,value/max*100)+'%';track.append(fill);item.append(track);item.append(el('span','',fmt(value)+(unit||'')));bars.append(item)}row.append(bars);daily.append(row)}
const body=document.getElementById('events');body.replaceChildren();for(const e of u.events){const tr=el('tr');for(const v of [e.at,e.mode,e.provider||'—',fmt(e.input_tokens),fmt(e.output_tokens),Number(e.processing_seconds||0).toFixed(1)+'s',e.runner||'DASHBIRD Admin',Number(e.cpu_seconds||0).toFixed(1)+'s',Number(e.ram_peak_mb||0).toFixed(1)+' MB',e.status])tr.append(el('td','',v));body.append(tr)}
const audit=document.getElementById('audit');audit.replaceChildren();for(const a of u.audit||[]){const tr=el('tr');for(const v of [a.at,a.actor,JSON.stringify(a.before||{}),JSON.stringify(a.after||{})])tr.append(el('td','',v));audit.append(tr)}
}
async function loadOptimizers(){const host=document.getElementById('optimizers');try{const d=await call('/dashboard/ai-usage/optimizers');host.replaceChildren();if(!d.available){document.getElementById('optimizerMeta').textContent='Raportul apare după prima cerere locală AI.';return}document.getElementById('optimizerMeta').textContent='Model: '+(d.model||'—')+' · Verificat: '+(d.checked_at||'—')+' · Inițializate: '+d.initialized_count+'/'+d.component_count;for(const [name,item] of Object.entries(d.components||{})){const card=el('div','metric');card.append(el('strong','',name));card.append(el('span','muted',item.status||'unknown'));card.append(el('span','muted',JSON.stringify(item.devices||item.libraries_loaded||item.cpu_target||item.detail||'')));host.append(card)}}catch(e){document.getElementById('optimizerMeta').textContent='Starea optimizatoarelor nu este disponibilă: '+e.message}}
async function loadAccounts(){const d=await call('/dashboard/ai-usage/accounts');accounts=d.accounts||[];account.replaceChildren();for(const a of accounts){const label=(a.login||a.email||a.account_id)+' · '+a.account_id;account.add(new Option(label,a.account_id))}if(!accounts.length)document.getElementById('accountMeta').textContent='Nu există conturi UMN înregistrate.';else await loadUsage();await loadOptimizers()}
account.addEventListener('change',()=>{periodSelect.value='';loadUsage().catch(e=>document.getElementById('notice').textContent=e.message)});periodSelect.addEventListener('change',()=>loadUsage().catch(e=>document.getElementById('notice').textContent=e.message));
document.getElementById('save').addEventListener('click',async()=>{try{const id=account.value;if(!id)throw Error('Selectează un cont.');const d=await call('/dashboard/ai-usage/account/'+encodeURIComponent(id)+'/limits',{messages:Number(document.getElementById('limitMessages').value),tokens:Number(document.getElementById('limitTokens').value),processing_minutes:Number(document.getElementById('limitMinutes').value)});document.getElementById('notice').textContent='Cotele au fost actualizate imediat.';await loadUsage()}catch(e){document.getElementById('notice').textContent=e.message}});
loadAccounts().catch(e=>document.getElementById('notice').textContent=e.message);
</script></body></html>'''


_AI_BILLING_PAGE = r'''<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN AI · Billing and Usage</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#08111f;color:#edf4ff;font:15px system-ui}.wrap{max-width:1180px;margin:24px auto;padding:16px}
a{color:#70d9d0;text-decoration:none}.muted{color:#9aabc7}.panel{background:#121f32;border:1px solid #2c4260;border-radius:17px;padding:18px;margin:14px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(180px,1fr));gap:12px}.metric{background:#0b1728;border:1px solid #2d4565;border-radius:13px;padding:14px}.metric strong{display:block;font-size:25px;margin:8px 0}.bar{height:9px;background:#263a55;border-radius:20px;overflow:hidden}.bar i{display:block;height:100%;background:linear-gradient(90deg,#35d5bd,#6c8cff);width:0}
.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}button,select{font:inherit;border-radius:10px;padding:12px;border:1px solid #3c5678}button{background:#3979ed;color:white;border:0;font-weight:800;cursor:pointer}button:disabled{opacity:.55;cursor:wait}select{background:#0b1728;color:white;width:100%}
table{width:100%;border-collapse:collapse;font-size:12px;min-width:900px}td,th{text-align:left;padding:9px;border-bottom:1px solid #2b405e;vertical-align:top}th{color:#a6bad6;position:sticky;top:0;background:#121f32}.scroll{overflow:auto;max-height:520px}
#notice{white-space:pre-wrap;min-height:24px;color:#a6f2d5}.daily{display:grid;grid-template-columns:100px 1fr;gap:12px;padding:9px 0;border-bottom:1px solid #263b58}.dailybars{display:grid;gap:5px}.dailyline{display:grid;grid-template-columns:82px 1fr 85px;gap:8px;align-items:center;font-size:12px}.mini{height:7px;background:#263a55;border-radius:10px;overflow:hidden}.mini i{display:block;height:100%;background:#48c9bd}
@media(max-width:600px){.wrap{padding:8px}.panel{padding:12px}.daily{grid-template-columns:1fr;gap:4px}.dailyline{grid-template-columns:65px 1fr 65px}}
</style></head><body><main class="wrap"><a href="https://mail.umn.internal">← UMN</a><h1>⚡ AI Billing and Usage</h1>
<p class="muted">Consum detaliat, cote lunare, credite gratuite și credite cumpărate. Creditele sunt unități virtuale interne UMN, nu bani sau instrumente financiare reale.</p>
<section class="grid" id="creditCards">
<div class="metric"><span class="muted">Credite gratuite luna aceasta</span><strong id="freeCredits">—</strong><span class="muted" id="freeReset">Se încarcă…</span></div>
<div class="metric"><span class="muted">Credite cumpărate rămase</span><strong id="paidCredits">—</strong><span class="muted">Sold persistent, reportat între luni</span></div>
<div class="metric"><span class="muted">Credite totale disponibile</span><strong id="totalCredits">—</strong><span class="muted">Gratuit + cumpărat</span></div>
<div class="metric"><span class="muted">Credite consumate din cumpărături</span><strong id="spentCredits">—</strong><span class="muted">În perioada selectată</span></div>
</section>
<section class="panel"><h2>📊 Usage · detalii avansate</h2><div class="row"><label class="muted">Perioadă<select id="period"></select></label><div class="muted" id="periodMeta">Se încarcă…</div></div><div class="grid" id="metrics"></div></section>
<section class="panel"><h2>Consum zilnic · ultimele 31 zile</h2><div id="daily"></div></section>
<section class="panel"><h2>💳 Billing · cumpără credite AI</h2><p class="muted">1 USD de credit = 100.000 tokenuri, 100 mesaje și 100 minute de procesare. Cotele gratuite sunt calculate automat din limitele lunare configurate de Admin. Creditele cumpărate se reportează între luni.</p>
<p class="muted">Conversie internă pentru simularea UMN Banking: 1 USD credit = 5,00 RON debitați din cardul virtual UMN.</p>
<div class="row"><label>Valoare credite<select id="creditAmount"><option value="100">$1.00 · 100.000 tokenuri · 100 mesaje · 100 min</option><option value="200">$2.00 · 200.000 tokenuri · 200 mesaje · 200 min</option><option value="500">$5.00 · 500.000 tokenuri · 500 mesaje · 500 min</option><option value="1000">$10.00 · 1.000.000 tokenuri · 1.000 mesaje · 1.000 min</option><option value="2000">$20.00 · 2.000.000 tokenuri · 2.000 mesaje · 2.000 min</option></select></label><div class="metric"><span class="muted">Total debitat din cardul UMN</span><strong id="ronPreview">5,00 RON</strong><span class="muted">Include conversia internă fixă UMN</span></div></div>
<button id="buy">Buy more credits →</button><div id="notice"></div></section>
<section class="panel"><h2>Istoric complet al solicitărilor AI</h2><div class="scroll"><table><thead><tr><th>Data</th><th>Mod</th><th>Motor</th><th>Input</th><th>Output</th><th>Timp total</th><th>Primul token</th><th>Prompt tok/s</th><th>Generare tok/s</th><th>Conexiune</th><th>Runner</th><th>Status / eroare</th></tr></thead><tbody id="events"></tbody></table></div></section>
</main><script>
const period=document.getElementById('period'),notice=document.getElementById('notice');let latestUsage=null;
const money=v=>'app, require_tag, owner_mailbox_context, instance_id_re, load_mailboxes, decrypt_mail_password, atomic_json=None, persist_paths=None, dashboard_authenticated=None, dashboard_csrf_ok=None, load_registry=None, load_finance_ledger=None, send_finance_email=None):
    global _AI_USAGE_ATOMIC_JSON, _AI_USAGE_PERSIST_PATHS
    _AI_USAGE_ATOMIC_JSON = atomic_json
    _AI_USAGE_PERSIST_PATHS = persist_paths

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
                local_ready = requests.get("http://127.0.0.1:11434/health", timeout=(1, 2)).ok or local_ready
            except requests.RequestException:
                pass
        return jsonify(ok=True, providers=_provider_slots(), local_available=local_ready,
                       local_model=os.environ.get("UMN_LLAMA_MODEL", "qwen3:4b"))


    @app.get("/api/v1/ai/usage/<instance_id>")
    def umn_ai_usage_for_owner(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        summary = _ai_usage_summary(account_id)
        return jsonify(ok=True, usage=summary)

    @app.get("/dashboard/ai-usage")
    def dashboard_ai_usage_page():
        if not dashboard_authenticated or not dashboard_authenticated():
            return redirect("/dashboard", code=303)
        csrf = session.get("umn_dashboard_csrf", "")
        return Response(_AI_USAGE_ADMIN_PAGE.replace("__CSRF__", json.dumps(csrf)),
                        content_type="text/html; charset=utf-8",
                        headers={"Cache-Control": "no-store"})

    @app.get("/dashboard/ai-usage/optimizers")
    def dashboard_ai_usage_optimizers():
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        report_path = Path(__file__).resolve().parent.parent / "runtime" / "umn-ai-performance.json"
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            optimization = report.get("per_request_optimization", {})
            return jsonify(ok=True, available=True, checked_at=optimization.get("checked_at"),
                           model=optimization.get("model"), components=optimization.get("components", {}),
                           initialized_count=optimization.get("initialized_count", 0),
                           component_count=optimization.get("component_count", 5))
        except (OSError, ValueError, TypeError):
            return jsonify(ok=True, available=False, components={})

    @app.get("/dashboard/ai-usage/accounts")
    def dashboard_ai_usage_accounts():
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        return jsonify(ok=True, accounts=_ai_usage_admin_accounts(load_registry, load_mailboxes))

    @app.get("/dashboard/ai-usage/account/<account_id>")
    def dashboard_ai_usage_account(account_id):
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
            return jsonify(ok=False, error="Identificator de cont invalid."), 400
        if account_id not in {item["account_id"] for item in _ai_usage_admin_accounts(load_registry, load_mailboxes)}:
            return jsonify(ok=False, error="Contul selectat nu este înregistrat în UMN."), 404
        selected_period = str(request.args.get("period") or "").strip() or None
        if selected_period and not re.fullmatch(r"20[0-9]{2}-(0[1-9]|1[0-2])", selected_period):
            return jsonify(ok=False, error="Perioada selectată este invalidă."), 400
        return jsonify(ok=True, usage=_ai_usage_summary(account_id, selected_period))

    @app.post("/dashboard/ai-usage/account/<account_id>/limits")
    def dashboard_ai_usage_limits(account_id):
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok or not dashboard_csrf_ok(payload):
            abort(403)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
            return jsonify(ok=False, error="Identificator de cont invalid."), 400
        if account_id not in {item["account_id"] for item in _ai_usage_admin_accounts(load_registry, load_mailboxes)}:
            return jsonify(ok=False, error="Contul selectat nu este înregistrat în UMN."), 404
        try:
            limits = {
                "messages": int(payload.get("messages")),
                "tokens": int(payload.get("tokens")),
                "processing_seconds": int(float(payload.get("processing_minutes")) * 60),
            }
        except (TypeError, ValueError, OverflowError):
            return jsonify(ok=False, error="Valorile cotelor trebuie să fie numere valide."), 400
        if not (0 <= limits["messages"] <= 1000000 and 0 <= limits["tokens"] <= 1000000000
                and 0 <= limits["processing_seconds"] <= 31536000):
            return jsonify(ok=False, error="Cotele sunt în afara intervalelor permise."), 400
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            account, period, usage = _ai_usage_account(store, account_id)
            before = dict(account["limits"])
            account["limits"] = limits
            store.setdefault("audit", []).append({
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "actor": str(session.get("username") or "DASHBIRD Master Admin")[:100], "account_id": account_id,
                "before": before, "after": limits,
            })
            store["audit"] = store["audit"][-500:]
            _ai_usage_save(store, "DASHBIRD Admin: AI usage limits changed")
        return jsonify(ok=True, limits=limits, usage=_ai_usage_summary(account_id))

    def _ai_billing_session():
        account_id = str(session.get("umn_ai_billing_account_id") or "")
        instance_id = str(session.get("umn_ai_billing_instance_id") or "")
        expires = int(session.get("umn_ai_billing_expires") or 0)
        if not account_id or not instance_id_re.fullmatch(instance_id) or expires < int(time.time()):
            return None
        return account_id, instance_id

    def _ai_billing_page_response():
        if not _ai_billing_session():
            return redirect("/account/login", code=303)
        csrf = str(session.get("umn_ai_billing_csrf") or "")
        page = _AI_BILLING_PAGE.replace("window.UMN_AI_CSRF||''", json.dumps(csrf))
        return Response(page, content_type="text/html; charset=utf-8",
                        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "strict-origin-when-cross-origin"})

    @app.post("/api/v1/ai/billing/handoff/<instance_id>")
    def umn_ai_billing_issue_page_handoff(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        registry = load_registry() if load_registry else {}
        instance = (registry.get("instances", {}) or {}).get(instance_id, {}) if isinstance(registry, dict) else {}
        owner_login = str(instance.get("account_login") or instance.get("account") or "").strip()
        if not owner_login:
            return jsonify(ok=False, error="Owner account is not registered for this instance."), 403
        token = secrets.token_urlsafe(36)
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        with _AI_BILLING_PAGE_HANDOFF_LOCK:
            now = int(time.time())
            for key, value in list(_AI_BILLING_PAGE_HANDOFFS.items()):
                if int(value.get("expires", 0)) < now:
                    _AI_BILLING_PAGE_HANDOFFS.pop(key, None)
            _AI_BILLING_PAGE_HANDOFFS[digest] = {
                "account_id": str(account_id), "instance_id": instance_id,
                "owner_login": owner_login, "expires": now + 180,
            }
        return jsonify(ok=True, url="https://api.umn.internal/account/ai/billing-and-usage/token?handoff=" + quote(token, safe=""))

    @app.get("/account/ai/billing-and-usage/token")
    def umn_ai_billing_page_token():
        token = str(request.args.get("handoff") or "")
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest() if token else ""
        with _AI_BILLING_PAGE_HANDOFF_LOCK:
            handoff = _AI_BILLING_PAGE_HANDOFFS.pop(digest, None)
        if not handoff or int(handoff.get("expires", 0)) < int(time.time()):
            return Response("Link UMN expirat sau deja utilizat. Redeschide Billing and Usage din asistentul AI.",
                            status=403, mimetype="text/plain; charset=utf-8")
        session["umn_ai_billing_account_id"] = handoff["account_id"]
        session["umn_ai_billing_instance_id"] = handoff["instance_id"]
        session["umn_ai_billing_owner"] = handoff["owner_login"]
        session["umn_ai_billing_expires"] = int(time.time()) + 3600
        session["umn_ai_billing_csrf"] = secrets.token_urlsafe(32)
        session.permanent = True
        return _ai_billing_page_response()

    @app.get("/account/ai/billing-and-usage")
    def umn_ai_billing_page():
        return _ai_billing_page_response()

    @app.get("/api/v1/ai/billing/usage")
    def umn_ai_billing_usage():
        identity = _ai_billing_session()
        if not identity:
            return jsonify(ok=False, error="Sesiunea Billing UMN a expirat. Redeschide pagina din asistentul AI."), 401
        account_id, instance_id = identity
        selected = str(request.args.get("period") or "").strip() or None
        if selected and not re.fullmatch(r"20[0-9]{2}-(0[1-9]|1[0-2])", selected):
            return jsonify(ok=False, error="Perioada selectată este invalidă."), 400
        return jsonify(ok=True, usage=_ai_usage_summary(account_id, selected))

    @app.post("/api/v1/ai/billing/checkout")
    def umn_ai_billing_create_checkout():
        identity = _ai_billing_session()
        if not identity:
            return jsonify(ok=False, error="Sesiunea Billing UMN a expirat."), 401
        if not secrets.compare_digest(str(request.headers.get("X-UMN-AI-CSRF") or ""),
                                      str(session.get("umn_ai_billing_csrf") or "")):
            return jsonify(ok=False, error="CSRF validation failed."), 403
        account_id, instance_id = identity
        payload = request.get_json(silent=True) or {}
        try:
            credits_minor = int(payload.get("credits_minor"))
        except (TypeError, ValueError, OverflowError):
            return jsonify(ok=False, error="Valoarea creditelor este invalidă."), 400
        if credits_minor not in {100, 200, 500, 1000, 2000}:
            return jsonify(ok=False, error="Alege una dintre valorile de credit disponibile."), 400
        owner_login = str(session.get("umn_ai_billing_owner") or "")
        order_id = "UMN-AICREDIT-" + secrets.token_hex(10).upper()
        invoice = "UMN-AIINV-" + secrets.token_hex(9).upper()
        token = secrets.token_urlsafe(36)
        now = int(time.time())
        order = {
            "order_id": order_id, "invoice": invoice, "account_id": account_id,
            "instance_id": instance_id, "owner_login": owner_login,
            "credits_minor": credits_minor, "charge_minor": credits_minor * 5,
            "currency": "USD", "charge_currency": "RON", "internal_usd_to_ron": 5,
            "status": "PENDING", "created_at": now, "expires": now + 900,
            "checkout_token_hash": hashlib.sha256(token.encode("utf-8")).hexdigest(),
            "handoff_consumed": False, "receipt_delivered_at": None,
        }
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            orders = store.setdefault("credit_orders", {})
            orders[order_id] = order
            _ai_usage_save(store, "UMN AI Billing: create credit purchase order " + order_id)
        return jsonify(ok=True, order_id=order_id, invoice=invoice,
                       checkout_url="https://shop.umn.internal/ai-credits/open/" + quote(token, safe=""),
                       credits_minor=credits_minor, charge_minor=credits_minor * 5,
                       currency="USD", charge_currency="RON", expires=now + 900), 201

    def _ai_find_credit_order(store, token, instance_id, account_id):
        digest = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
        for order in store.setdefault("credit_orders", {}).values():
            if (hmac.compare_digest(str(order.get("checkout_token_hash") or ""), digest)
                    and order.get("instance_id") == instance_id
                    and order.get("account_id") == str(account_id)):
                return order
        return None

    @app.get("/api/v1/finance/<instance_id>/ai-credits/handoff/<token>")
    def umn_ai_credit_consume_handoff(instance_id, token):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            order = _ai_find_credit_order(store, token, instance_id, account_id)
            if (not order or order.get("status") != "PENDING" or int(order.get("expires", 0)) < int(time.time())
                    or order.get("handoff_consumed")):
                return jsonify(ok=False, error="AI credit checkout handoff is invalid, expired or already used."), 404
            order["handoff_consumed"] = True
            _ai_usage_save(store, "UMN AI Billing: consume checkout handoff " + order["order_id"])
            result = {key: order.get(key) for key in ("order_id", "invoice", "owner_login", "credits_minor",
                      "charge_minor", "currency", "charge_currency", "expires")}
        return jsonify(ok=True, owner=result["owner_login"], order=result)

    @app.get("/api/v1/finance/<instance_id>/ai-credits/order/<token>")
    def umn_ai_credit_get_order(instance_id, token):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            order = _ai_find_credit_order(store, token, instance_id, account_id)
            requested_owner = str(request.args.get("owner") or "")
            if not order or order.get("status") != "PENDING" or int(order.get("expires", 0)) < int(time.time()):
                return jsonify(ok=False, error="AI credit order is missing, expired or already completed."), 404
            if requested_owner and not hmac.compare_digest(requested_owner, str(order.get("owner_login") or "")):
                return jsonify(ok=False, error="AI credit order Owner identity mismatch."), 403
            result = {key: order.get(key) for key in ("order_id", "invoice", "owner_login", "credits_minor",
                      "charge_minor", "currency", "charge_currency", "expires")}
        return jsonify(ok=True, order=result)

    @app.post("/api/v1/finance/<instance_id>/ai-credits/purchase")
    def umn_ai_credit_purchase(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        order_id = str(payload.get("order_id") or "")
        debit_reference = str(payload.get("debit_reference") or "")
        card_id = str(payload.get("card_id") or "")
        try:
            credits_minor = int(payload.get("credits_minor"))
            charge_minor = int(payload.get("charge_minor"))
        except (TypeError, ValueError, OverflowError):
            return jsonify(ok=False, error="Invalid AI credit purchase amount."), 400
        if not re.fullmatch(r"UMN-AICREDIT-[A-F0-9]{20}", order_id):
            return jsonify(ok=False, error="Invalid AI credit order identity."), 400
        if debit_reference != "UMN-AI-CREDITS-" + order_id or not re.fullmatch(r"UMN-CARD-[A-F0-9]{18}", card_id):
            return jsonify(ok=False, error="Invalid AI credit debit reference or card identity."), 400
        if credits_minor not in {100, 200, 500, 1000, 2000} or charge_minor != credits_minor * 5:
            return jsonify(ok=False, error="AI credit price does not match the fixed UMN conversion."), 400
        billing = payload.get("billing_address") if isinstance(payload.get("billing_address"), dict) else {}
        billing = {key: str(billing.get(key) or "").strip()[:160] for key in
                   ("name", "street", "city", "region", "postal_code", "country")}
        if any(not billing[key] for key in billing):
            return jsonify(ok=False, error="Billing address is incomplete."), 400
        if not callable(load_finance_ledger):
            return jsonify(ok=False, error="UMN Finance ledger verification is unavailable."), 503
        ledger = load_finance_ledger()
        debit = next((item for item in reversed(ledger.get("transactions", []))
                      if item.get("reference") == debit_reference), None)
        if (not isinstance(debit, dict) or debit.get("kind") != "CARD_SHOP_PAYMENT"
                or debit.get("owner") != str(payload.get("owner") or "")
                or debit.get("instance_id") != instance_id or debit.get("card_id") != card_id
                or int(debit.get("amount_minor", 0)) != -charge_minor):
            return jsonify(ok=False, error="Verified UMN card debit was not found for this AI credit order."), 409
        email_payload = None
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            order = store.setdefault("credit_orders", {}).get(order_id)
            if not isinstance(order, dict) or order.get("instance_id") != instance_id or order.get("account_id") != str(account_id):
                return jsonify(ok=False, error="AI credit order does not belong to this UMN account."), 404
            if not hmac.compare_digest(str(order.get("owner_login") or ""), str(payload.get("owner") or "")):
                return jsonify(ok=False, error="AI credit order Owner identity mismatch."), 403
            if order.get("status") == "PAID":
                result_balance = int(store.setdefault("accounts", {}).setdefault(str(account_id), {}).get("paid_credits_minor", 0))
                return jsonify(ok=True, status="PAID", replayed=True, order_id=order_id,
                               invoice=order.get("invoice"), credits_minor=credits_minor,
                               purchased_balance_minor=result_balance)
            if (order.get("status") != "PENDING" or int(order.get("credits_minor", 0)) != credits_minor
                    or int(order.get("charge_minor", 0)) != charge_minor
                    or str(order.get("invoice") or "") != str(payload.get("invoice") or "")):
                return jsonify(ok=False, error="AI credit order details do not match the verified checkout."), 409
            account = store.setdefault("accounts", {}).setdefault(str(account_id), {
                "limits": dict(_AI_USAGE_DEFAULT_LIMITS), "periods": {}, "paid_credits_minor": 0})
            account["paid_credits_minor"] = max(0, int(account.get("paid_credits_minor", 0))) + credits_minor
            order.update({"status": "PAID", "paid_at": int(time.time()), "debit_reference": debit_reference,
                          "card_id": card_id, "billing_address": billing})
            store.setdefault("credit_ledger", []).append({
                "order_id": order_id, "invoice": order["invoice"], "account_id": str(account_id),
                "credits_minor": credits_minor, "charge_minor": charge_minor,
                "created_at": int(time.time()), "kind": "AI_CREDIT_PURCHASE",
            })
            store["credit_ledger"] = store["credit_ledger"][-2000:]
            _ai_usage_save(store, "UMN AI Billing: credit verified purchase " + order_id)
            result_balance = int(account["paid_credits_minor"])
            email_payload = dict(order)
        email_pending = False
        if email_payload and not email_payload.get("receipt_delivered_at"):
            mailbox = (load_mailboxes() or {}).get("mailboxes", {}).get(str(account_id), {}) if load_mailboxes else {}
            recipient = str(mailbox.get("selected_email") or mailbox.get("email") or mailbox.get("address") or "").strip()
            if recipient and callable(send_finance_email):
                amount_usd = credits_minor / 100
                amount_ron = charge_minor / 100
                plain = (f"Achiziția UMN AI Credits a fost confirmată.\nComandă: {order_id}\nFactură: {email_payload['invoice']}\n"
                         f"Credite adăugate: USD {amount_usd:.2f}\nDebitat: {amount_ron:.2f} RON\n"
                         f"Sold credite cumpărate: USD {result_balance/100:.2f}\n")
                address_text = html.escape(", ".join(billing[key] for key in ("name", "street", "city", "region", "postal_code", "country")))
                html_body = ("<h1>UMN AI Credits · Confirmare</h1><p>Plata virtuală UMN a fost confirmată.</p>"
                             f"<p>Comandă: {order_id}<br>Factură: {email_payload['invoice']}<br>"
                             f"Credite: USD {amount_usd:.2f}<br>Debitat: {amount_ron:.2f} RON</p>"
                             f"<p>Adresă de facturare: {address_text}</p>")
                try:
                    send_finance_email(recipient, "UMN AI Credits — confirmare " + order_id,
                                       plain, html_body, "ai-credit-receipt")
                    with _AI_USAGE_LOCK:
                        store = _ai_usage_load()
                        saved = store.setdefault("credit_orders", {}).get(order_id, {})
                        saved["receipt_delivered_at"] = int(time.time())
                        _ai_usage_save(store, "UMN AI Billing: receipt delivered " + order_id)
                except Exception:
                    _LOGGER.exception("UMN AI credit receipt delivery is pending for %s", order_id)
                    email_pending = True
            else:
                email_pending = True
        return jsonify(ok=True, status="PAID", order_id=order_id, invoice=payload.get("invoice"),
                       credits_minor=credits_minor, purchased_balance_minor=result_balance,
                       email_pending=email_pending)

    @app.post("/api/v1/finance/<instance_id>/ai-credits/declined")
    def umn_ai_credit_declined(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        order_id = str(payload.get("order_id") or "")
        reason = str(payload.get("reason") or "Plata nu a fost acceptată.")[:300]
        if not re.fullmatch(r"UMN-AICREDIT-[A-F0-9]{20}", order_id):
            return jsonify(ok=False, error="Invalid AI credit order identity."), 400
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            order = store.setdefault("credit_orders", {}).get(order_id)
            if not isinstance(order, dict) or order.get("instance_id") != instance_id or order.get("account_id") != str(account_id):
                return jsonify(ok=False, error="AI credit order not found."), 404
            if order.get("status") == "PAID":
                return jsonify(ok=False, error="A paid order cannot be marked declined."), 409
            order.update({"status": "DECLINED", "declined_at": int(time.time()), "decline_reason": reason})
            _ai_usage_save(store, "UMN AI Billing: declined order " + order_id)
        mailbox = (load_mailboxes() or {}).get("mailboxes", {}).get(str(account_id), {}) if load_mailboxes else {}
        recipient = str(mailbox.get("selected_email") or mailbox.get("email") or mailbox.get("address") or "").strip()
        email_pending = False
        if recipient and callable(send_finance_email):
            plain = f"Plata pentru UMN AI Credits nu a fost finalizată.\nComandă: {order_id}\nMotiv: {reason}\n"
            html_body = "<h1>UMN AI Credits · Plată nefinalizată</h1><p>Comandă: " + html.escape(order_id) + "</p><p>Motiv: " + html.escape(reason) + "</p>"
            try:
                send_finance_email(recipient, "UMN AI Credits — plată nefinalizată " + order_id,
                                   plain, html_body, "ai-credit-payment-declined")
            except Exception:
                _LOGGER.exception("UMN AI credit decline email failed for %s", order_id)
                email_pending = True
        return jsonify(ok=True, status="DECLINED", email_pending=email_pending)

    @app.post("/api/ai/llama/token")
    @app.post("/api/ai/ollama/token")  # Backwards-compatible route for older Hosting releases.
    def umn_ai_issue_llama_token():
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
                return jsonify(ok=False, error="Motorul local llama.cpp din Admin nu este activ."), 503
            # Skip a separate health round-trip on every message. The stream request
            # itself reports a connection failure immediately if llama-server is down.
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
        # Legacy endpoint intentionally retired: model inference is Admin-only.
        return jsonify(ok=False, error="Hosting AI workers are disabled. Use the central Admin llama.cpp engine."), 410

    @app.post("/api/v1/ai/chat/stream/<instance_id>")
    def umn_ai_chat_stream(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode = access["mode"]
        provider_slot = access["provider_slot"]
        providers = _ordered_provider_configs(mode, provider_slot)
        local_enabled = os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        allow_local_fallback = mode in {"local", "cloud"}
        if not providers and not (local_enabled and allow_local_fallback):
            return jsonify(ok=False, error="Asistentul AI nu are niciun motor disponibil în DASHBIRD Admin."), 503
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
            total += len(content)
            safe.append({"role": item["role"], "content": content})
        if total > 24000:
            return jsonify(ok=False, error="Conversația depășește limita permisă."), 413
        context = payload.get("context", {})
        if not isinstance(context, dict):
            context = {}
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
                if time.time() - value.get("updated", 0) > 86400:
                    _AI_CONTEXT_CACHE.pop(key, None)
        mailbox = load_mailboxes().get("mailboxes", {}).get(account_id, {})
        context["owner_mailbox"] = {
            "active": isinstance(mailbox, dict) and mailbox.get("status") == "active",
            "address": (mailbox.get("selected_email") or mailbox.get("email")) if isinstance(mailbox, dict) else None,
        }
        safe_context = json.dumps(context, ensure_ascii=False)[:12000]
        if safe_context.strip():
            safe.insert(0, {"role": "user", "content": "Context tehnic sigur UMN: " + safe_context})

        usage_context, quota_error = _ai_usage_begin(account_id, safe, mode, provider_slot)
        if quota_error:
            return jsonify(ok=False, error=quota_error, usage=_ai_usage_summary(account_id)), 429

        def events():
            raw = ""
            token_started = False
            used_provider = "unavailable"
            success = False
            failure_message = ""
            diagnostics = {"request_mode": mode, "provider_slot": provider_slot}
            deadline = time.monotonic() + min(600.0, usage_context["remaining_seconds"])

            def stream_source(source, provider_name):
                nonlocal raw, token_started, used_provider
                for delta in source:
                    if not delta:
                        continue
                    candidate = raw + str(delta)
                    allowed, _ = _ai_usage_output_allowed(usage_context, candidate)
                    if not allowed:
                        raise RuntimeError("Ai atins limita lunară de tokenuri AI. Cere o cotă suplimentară sau așteaptă resetarea.")
                    raw = candidate
                    token_started = True
                    used_provider = provider_name
                    yield "event: delta\ndata: " + json.dumps({"text": str(delta)}, ensure_ascii=True) + "\n\n"

            try:
                for index, entry in enumerate(providers):
                    if time.monotonic() >= deadline - 2:
                        break
                    try:
                        remaining = max(1.0, deadline - time.monotonic())
                        provider_deadline = min(deadline - 1, time.monotonic() + max(7.0, min(22.0, remaining / max(1, len(providers) - index + 1))))
                        for event in stream_source(_provider_stream(entry, safe, provider_deadline), entry["provider"]):
                            yield event
                        answer = _apply_action_intent(_parse_answer(raw), safe)
                        success = True
                        yield "event: done\ndata: " + json.dumps({"ok": True, "provider": entry["provider"], **answer}, ensure_ascii=True) + "\n\n"
                        return
                    except Exception as exc:
                        message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                        app.logger.warning("UMN AI provider failed (%s): %s", entry["provider"], message)
                        if token_started:
                            failure_message = message
                            yield "event: error\ndata: " + json.dumps({"error": message}, ensure_ascii=True) + "\n\n"
                            return
                        failure_message = message
                        continue

                # Runtime readiness and CPU-library checks are performed at Admin startup,
                # never synchronously in the user's message path.
                local_errors = []
                try:
                    yield "event: status\ndata: " + json.dumps({"stage": "local_connect", "message": "Conectez motorul local de inferență."}, ensure_ascii=True) + "\n\n"
                    for kind, node, value in _stream_local_pool(safe, deadline, local_enabled, diagnostics):
                        if kind == "progress":
                            yield "event: progress\ndata: " + json.dumps({"stage": "prompt_processing", **(value or {})}, ensure_ascii=True) + "\n\n"
                        elif kind == "delta":
                            for event in stream_source([value], node):
                                yield event
                        elif kind == "error":
                            local_errors.append(str(node) + ": " + str(value))
                            failure_message = " | ".join(local_errors[-5:])
                            if token_started:
                                yield "event: error\ndata: " + json.dumps({"error": str(value)[:500]}, ensure_ascii=True) + "\n\n"
                                return
                        elif kind == "done":
                            answer = _apply_action_intent(_parse_answer(raw), safe)
                            success = True
                            yield "event: done\ndata: " + json.dumps({"ok": True, "provider": node, "diagnostics": diagnostics, **answer}, ensure_ascii=True) + "\n\n"
                            return
                except Exception as exc:
                    failure_message = str(exc)[:500]
                    yield "event: error\ndata: " + json.dumps({"error": failure_message}, ensure_ascii=True) + "\n\n"
                    return
                if local_errors:
                    failure_message = " | ".join(local_errors[-5:])

                summary = "Nu a fost disponibil niciun motor AI. " + (failure_message or "Verifică disponibilitatea furnizorilor și a motorului local din Admin.")
                yield "event: error\ndata: " + json.dumps({"error": summary[:1800]}, ensure_ascii=True) + "\n\n"
            finally:
                _ai_usage_finish(usage_context, raw, used_provider, success, failure_message, diagnostics)

        return Response(stream_with_context(events()), content_type="text/event-stream; charset=utf-8",
                        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no",
                                 "Connection": "keep-alive"})

    @app.post("/api/v1/ai/chat/<instance_id>")
    def umn_ai_chat(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode, provider_slot = access["mode"], access["provider_slot"]
        providers = _ordered_provider_configs(mode, provider_slot)
        local_enabled = os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        if not providers and not local_enabled:
            return jsonify(ok=False, error="Asistentul AI nu are niciun motor disponibil în DASHBIRD Admin."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            return jsonify(ok=False, error="Conversația este invalidă sau prea lungă."), 400
        safe, total = [], 0
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
                return jsonify(ok=False, error="Mesaj invalid în conversație."), 400
            content = item.get("content")
            if not isinstance(content, str) or not content.strip() or len(content) > 8000:
                return jsonify(ok=False, error="Mesajul trebuie să conțină între 1 și 8000 de caractere."), 400
            total += len(content)
            safe.append({"role": item["role"], "content": content})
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
        safe.insert(0, {"role": "user", "content": "Context sigur și actual al instanței UMN (datele private și secretele au fost eliminate): " + safe_context + "\n\nDASHBIRD Admin documentation (sanitized):\n" + "\n\n".join(admin_docs)[:10000]})
        usage_context, quota_error = _ai_usage_begin(account_id, safe, mode, provider_slot)
        if quota_error:
            return jsonify(ok=False, error=quota_error, usage=_ai_usage_summary(account_id)), 429
        deadline = time.monotonic() + min(600.0, usage_context["remaining_seconds"])
        failures = []
        for index, entry in enumerate(providers):
            if time.monotonic() >= deadline - 2:
                break
            try:
                remaining = max(1.0, deadline - time.monotonic())
                provider_deadline = min(deadline - 1, time.monotonic() + max(7.0, min(22.0, remaining / max(1, len(providers) - index + 1))))
                raw = "".join(_provider_stream(entry, safe, provider_deadline))
                allowed, _ = _ai_usage_output_allowed(usage_context, raw)
                if not allowed:
                    error = "Ai atins limita lunară de tokenuri AI."
                    _ai_usage_finish(usage_context, raw, entry["provider"], False, error)
                    return jsonify(ok=False, error=error, usage=_ai_usage_summary(account_id)), 429
                answer = _apply_action_intent(_parse_answer(raw), safe)
                _ai_usage_finish(usage_context, raw, entry["provider"], True)
                return jsonify(ok=True, provider=entry["provider"], usage=_ai_usage_summary(account_id), **answer)
            except Exception as exc:
                message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                failures.append(entry["provider"] + ": " + message)
        local_raw = ""
        local_provider = "unavailable"
        for kind, node, value in _stream_local_pool(safe, deadline, local_enabled):
            if kind == "delta":
                local_raw += str(value or "")
                local_provider = node
                allowed, _ = _ai_usage_output_allowed(usage_context, local_raw)
                if not allowed:
                    error = "Ai atins limita lunară de tokenuri AI."
                    _ai_usage_finish(usage_context, local_raw, local_provider, False, error)
                    return jsonify(ok=False, error=error, usage=_ai_usage_summary(account_id)), 429
            elif kind == "error":
                failures.append(str(node) + ": " + str(value)[:400])
            elif kind == "done":
                answer = _apply_action_intent(_parse_answer(local_raw), safe)
                _ai_usage_finish(usage_context, local_raw, local_provider, True)
                return jsonify(ok=True, provider=local_provider, usage=_ai_usage_summary(account_id), **answer)
        detail = " | ".join(failures[-5:]) or "No AI backend is configured."
        _ai_usage_finish(usage_context, "", "unavailable", False, detail)
        app.logger.warning("UMN AI synchronous request failed: %s", detail[:1200])
        return jsonify(ok=False, error=detail[:1800], usage=_ai_usage_summary(account_id)), 502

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
+(Math.max(0,Number(v||0))/100).toFixed(2);
const fmt=v=>new Intl.NumberFormat('ro-RO').format(Number(v||0));
async function call(url,body){const r=await fetch(url,{method:body?'POST':'GET',headers:{'Content-Type':'application/json','X-UMN-AI-CSRF':window.UMN_AI_CSRF||''},body:body?JSON.stringify(body):undefined,cache:'no-store'});const d=await r.json();if(!r.ok||d.ok===false)throw Error(d.error||'Solicitarea a eșuat.');return d}
function metric(label,used,limit,unit){const card=document.createElement('div');card.className='metric';const name=document.createElement('span');name.className='muted';name.textContent=label;const value=document.createElement('strong');value.textContent=fmt(used)+' / '+fmt(limit);const small=document.createElement('span');small.className='muted';small.textContent=unit;card.append(name,value,small);const bar=document.createElement('div');bar.className='bar';const fill=document.createElement('i');fill.style.width=(limit>0?Math.min(100,Number(used||0)/limit*100):0)+'%';bar.append(fill);card.append(bar);return card}
function cell(row,value){const td=document.createElement('td');td.textContent=String(value??'—');row.append(td)}
function render(u){
 latestUsage=u;const credits=u.credits||{},used=u.used||{},limits=u.limits||{};
 document.getElementById('freeCredits').textContent=money(credits.free_monthly_minor);
 document.getElementById('freeReset').textContent='Disponibil acum: '+money(credits.free_remaining_minor)+' · reset '+new Date(u.reset_at).toLocaleString('ro-RO');
 document.getElementById('paidCredits').textContent=money(credits.purchased_balance_minor);
 document.getElementById('totalCredits').textContent=money(credits.total_remaining_minor);
 document.getElementById('spentCredits').textContent=money(credits.paid_spent_this_month_minor);
 document.getElementById('periodMeta').textContent='Perioadă '+u.period+' · resetare '+new Date(u.reset_at).toLocaleString('ro-RO');
 const m=document.getElementById('metrics');m.replaceChildren(
 metric('Mesaje',used.messages,limits.messages,'mesaje · gratuit '+fmt((u.free_limits||{}).messages||0)),
 metric('Tokenuri totale',used.tokens,limits.tokens,'input '+fmt(used.input_tokens)+' · output '+fmt(used.output_tokens)),
 metric('Procesare',Math.round(used.processing_seconds/60*10)/10,Math.round(limits.processing_seconds/60),'minute'),
 metric('CPU gateway',used.cpu_seconds,null,'secunde CPU Python · nu include llama-server'),
 metric('RAM gateway peak',used.ram_peak_mb,null,'MB RSS maxim proces Admin'));
 const d=document.getElementById('daily');d.replaceChildren();const max={messages:1,tokens:1,processing_seconds:1};for(const x of u.daily||[])for(const k of Object.keys(max))max[k]=Math.max(max[k],Number(x[k]||0));
 for(const day of u.daily||[]){const row=document.createElement('div');row.className='daily';const date=document.createElement('strong');date.textContent=day.date;row.append(date);const bars=document.createElement('div');bars.className='dailybars';for(const [key,label] of [['messages','Mesaje'],['tokens','Tokenuri'],['processing_seconds','Procesare']]){const line=document.createElement('div');line.className='dailyline';const name=document.createElement('span');name.textContent=label;const track=document.createElement('div');track.className='mini';const fill=document.createElement('i');fill.style.width=Math.min(100,Number(day[key]||0)/max[key]*100)+'%';track.append(fill);const amount=document.createElement('span');amount.textContent=fmt(day[key]);line.append(name,track,amount);bars.append(line)}row.append(bars);d.append(row)}
 const body=document.getElementById('events');body.replaceChildren();for(const e of u.events||[]){const tr=document.createElement('tr'),t=e.inference_timings||{},lt=t.llama_timings||{};cell(tr,e.at);cell(tr,e.mode);cell(tr,e.provider);cell(tr,fmt(e.input_tokens));cell(tr,fmt(e.output_tokens));cell(tr,Number(e.processing_seconds||0).toFixed(2)+'s');cell(tr,t.first_token_seconds===undefined?'—':Number(t.first_token_seconds).toFixed(2)+'s');cell(tr,lt.prompt_per_second===undefined?'—':Number(lt.prompt_per_second).toFixed(1));cell(tr,lt.predicted_per_second===undefined?'—':Number(lt.predicted_per_second).toFixed(1));cell(tr,t.upstream_connect_seconds===undefined?'—':Number(t.upstream_connect_seconds).toFixed(3)+'s');cell(tr,e.runner);cell(tr,(e.status||'')+(e.error?' · '+e.error:''));body.append(tr)}
}
async function load(){try{const selected=period.value;const d=await call('/api/v1/ai/billing/usage'+(selected?'?period='+encodeURIComponent(selected):''));const u=d.usage;const wanted=selected||u.period;period.replaceChildren();for(const p of u.available_periods||[u.period])period.add(new Option(p,p));period.value=wanted;render(u)}catch(e){notice.textContent='Eroare la încărcarea consumului: '+e.message}}
period.addEventListener('change',load);
document.getElementById('creditAmount').addEventListener('change',()=>{document.getElementById('ronPreview').textContent=(Number(creditAmount.value)*5/100).toFixed(2)+' RON'});
document.getElementById('buy').addEventListener('click',async()=>{const popup=window.open('about:blank','umn-ai-credit-checkout','popup,width=560,height=780');if(!popup){notice.textContent='Permite ferestrele pop-up pentru Checkout UMN.';return}const button=document.getElementById('buy');button.disabled=true;notice.textContent='Se pregătește checkout-ul securizat…';try{const d=await call('/api/v1/ai/billing/checkout',{credits_minor:Number(creditAmount.value)});popup.location.replace(d.checkout_url);notice.textContent='Comanda '+d.order_id+' a fost creată. Finalizează plata în fila Checkout.'}catch(e){popup.close();notice.textContent=e.message}finally{button.disabled=false}});
const result=new URLSearchParams(location.search).get('payment');if(result==='success')notice.textContent='✓ Plata a fost confirmată. Creditele au fost adăugate în cont.';else if(result==='declined'||result==='error')notice.textContent='Plata nu a fost finalizată: '+(new URLSearchParams(location.search).get('reason')||'verifică e-mailul UMN pentru detalii.');
load();</script></body></html>''';



def register_ai_routes(app, require_tag, owner_mailbox_context, instance_id_re, load_mailboxes, decrypt_mail_password, atomic_json=None, persist_paths=None, dashboard_authenticated=None, dashboard_csrf_ok=None, load_registry=None, load_finance_ledger=None, send_finance_email=None):
    global _AI_USAGE_ATOMIC_JSON, _AI_USAGE_PERSIST_PATHS
    _AI_USAGE_ATOMIC_JSON = atomic_json
    _AI_USAGE_PERSIST_PATHS = persist_paths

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
                local_ready = requests.get("http://127.0.0.1:11434/health", timeout=(1, 2)).ok or local_ready
            except requests.RequestException:
                pass
        return jsonify(ok=True, providers=_provider_slots(), local_available=local_ready,
                       local_model=os.environ.get("UMN_LLAMA_MODEL", "qwen3:4b"))


    @app.get("/api/v1/ai/usage/<instance_id>")
    def umn_ai_usage_for_owner(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        summary = _ai_usage_summary(account_id)
        return jsonify(ok=True, usage=summary)

    @app.get("/dashboard/ai-usage")
    def dashboard_ai_usage_page():
        if not dashboard_authenticated or not dashboard_authenticated():
            return redirect("/dashboard", code=303)
        csrf = session.get("umn_dashboard_csrf", "")
        return Response(_AI_USAGE_ADMIN_PAGE.replace("__CSRF__", json.dumps(csrf)),
                        content_type="text/html; charset=utf-8",
                        headers={"Cache-Control": "no-store"})

    @app.get("/dashboard/ai-usage/optimizers")
    def dashboard_ai_usage_optimizers():
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        report_path = Path(__file__).resolve().parent.parent / "runtime" / "umn-ai-performance.json"
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            optimization = report.get("per_request_optimization", {})
            return jsonify(ok=True, available=True, checked_at=optimization.get("checked_at"),
                           model=optimization.get("model"), components=optimization.get("components", {}),
                           initialized_count=optimization.get("initialized_count", 0),
                           component_count=optimization.get("component_count", 5))
        except (OSError, ValueError, TypeError):
            return jsonify(ok=True, available=False, components={})

    @app.get("/dashboard/ai-usage/accounts")
    def dashboard_ai_usage_accounts():
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        return jsonify(ok=True, accounts=_ai_usage_admin_accounts(load_registry, load_mailboxes))

    @app.get("/dashboard/ai-usage/account/<account_id>")
    def dashboard_ai_usage_account(account_id):
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
            return jsonify(ok=False, error="Identificator de cont invalid."), 400
        if account_id not in {item["account_id"] for item in _ai_usage_admin_accounts(load_registry, load_mailboxes)}:
            return jsonify(ok=False, error="Contul selectat nu este înregistrat în UMN."), 404
        selected_period = str(request.args.get("period") or "").strip() or None
        if selected_period and not re.fullmatch(r"20[0-9]{2}-(0[1-9]|1[0-2])", selected_period):
            return jsonify(ok=False, error="Perioada selectată este invalidă."), 400
        return jsonify(ok=True, usage=_ai_usage_summary(account_id, selected_period))

    @app.post("/dashboard/ai-usage/account/<account_id>/limits")
    def dashboard_ai_usage_limits(account_id):
        if not dashboard_authenticated or not dashboard_authenticated():
            abort(401)
        payload = request.get_json(silent=True) or {}
        if not dashboard_csrf_ok or not dashboard_csrf_ok(payload):
            abort(403)
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", account_id):
            return jsonify(ok=False, error="Identificator de cont invalid."), 400
        if account_id not in {item["account_id"] for item in _ai_usage_admin_accounts(load_registry, load_mailboxes)}:
            return jsonify(ok=False, error="Contul selectat nu este înregistrat în UMN."), 404
        try:
            limits = {
                "messages": int(payload.get("messages")),
                "tokens": int(payload.get("tokens")),
                "processing_seconds": int(float(payload.get("processing_minutes")) * 60),
            }
        except (TypeError, ValueError, OverflowError):
            return jsonify(ok=False, error="Valorile cotelor trebuie să fie numere valide."), 400
        if not (0 <= limits["messages"] <= 1000000 and 0 <= limits["tokens"] <= 1000000000
                and 0 <= limits["processing_seconds"] <= 31536000):
            return jsonify(ok=False, error="Cotele sunt în afara intervalelor permise."), 400
        with _AI_USAGE_LOCK:
            store = _ai_usage_load()
            account, period, usage = _ai_usage_account(store, account_id)
            before = dict(account["limits"])
            account["limits"] = limits
            store.setdefault("audit", []).append({
                "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "actor": str(session.get("username") or "DASHBIRD Master Admin")[:100], "account_id": account_id,
                "before": before, "after": limits,
            })
            store["audit"] = store["audit"][-500:]
            _ai_usage_save(store, "DASHBIRD Admin: AI usage limits changed")
        return jsonify(ok=True, limits=limits, usage=_ai_usage_summary(account_id))

    @app.post("/api/ai/llama/token")
    @app.post("/api/ai/ollama/token")  # Backwards-compatible route for older Hosting releases.
    def umn_ai_issue_llama_token():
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
                return jsonify(ok=False, error="Motorul local llama.cpp din Admin nu este activ."), 503
            # Skip a separate health round-trip on every message. The stream request
            # itself reports a connection failure immediately if llama-server is down.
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
        # Legacy endpoint intentionally retired: model inference is Admin-only.
        return jsonify(ok=False, error="Hosting AI workers are disabled. Use the central Admin llama.cpp engine."), 410

    @app.post("/api/v1/ai/chat/stream/<instance_id>")
    def umn_ai_chat_stream(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode = access["mode"]
        provider_slot = access["provider_slot"]
        providers = _ordered_provider_configs(mode, provider_slot)
        local_enabled = os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        allow_local_fallback = mode in {"local", "cloud"}
        if not providers and not (local_enabled and allow_local_fallback):
            return jsonify(ok=False, error="Asistentul AI nu are niciun motor disponibil în DASHBIRD Admin."), 503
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
            total += len(content)
            safe.append({"role": item["role"], "content": content})
        if total > 24000:
            return jsonify(ok=False, error="Conversația depășește limita permisă."), 413
        context = payload.get("context", {})
        if not isinstance(context, dict):
            context = {}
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
                if time.time() - value.get("updated", 0) > 86400:
                    _AI_CONTEXT_CACHE.pop(key, None)
        mailbox = load_mailboxes().get("mailboxes", {}).get(account_id, {})
        context["owner_mailbox"] = {
            "active": isinstance(mailbox, dict) and mailbox.get("status") == "active",
            "address": (mailbox.get("selected_email") or mailbox.get("email")) if isinstance(mailbox, dict) else None,
        }
        safe_context = json.dumps(context, ensure_ascii=False)[:12000]
        if safe_context.strip():
            safe.insert(0, {"role": "user", "content": "Context tehnic sigur UMN: " + safe_context})

        usage_context, quota_error = _ai_usage_begin(account_id, safe, mode, provider_slot)
        if quota_error:
            return jsonify(ok=False, error=quota_error, usage=_ai_usage_summary(account_id)), 429

        def events():
            raw = ""
            token_started = False
            used_provider = "unavailable"
            success = False
            failure_message = ""
            diagnostics = {"request_mode": mode, "provider_slot": provider_slot}
            deadline = time.monotonic() + min(600.0, usage_context["remaining_seconds"])

            def stream_source(source, provider_name):
                nonlocal raw, token_started, used_provider
                for delta in source:
                    if not delta:
                        continue
                    candidate = raw + str(delta)
                    allowed, _ = _ai_usage_output_allowed(usage_context, candidate)
                    if not allowed:
                        raise RuntimeError("Ai atins limita lunară de tokenuri AI. Cere o cotă suplimentară sau așteaptă resetarea.")
                    raw = candidate
                    token_started = True
                    used_provider = provider_name
                    yield "event: delta\ndata: " + json.dumps({"text": str(delta)}, ensure_ascii=True) + "\n\n"

            try:
                for index, entry in enumerate(providers):
                    if time.monotonic() >= deadline - 2:
                        break
                    try:
                        remaining = max(1.0, deadline - time.monotonic())
                        provider_deadline = min(deadline - 1, time.monotonic() + max(7.0, min(22.0, remaining / max(1, len(providers) - index + 1))))
                        for event in stream_source(_provider_stream(entry, safe, provider_deadline), entry["provider"]):
                            yield event
                        answer = _apply_action_intent(_parse_answer(raw), safe)
                        success = True
                        yield "event: done\ndata: " + json.dumps({"ok": True, "provider": entry["provider"], **answer}, ensure_ascii=True) + "\n\n"
                        return
                    except Exception as exc:
                        message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                        app.logger.warning("UMN AI provider failed (%s): %s", entry["provider"], message)
                        if token_started:
                            failure_message = message
                            yield "event: error\ndata: " + json.dumps({"error": message}, ensure_ascii=True) + "\n\n"
                            return
                        failure_message = message
                        continue

                # Runtime readiness and CPU-library checks are performed at Admin startup,
                # never synchronously in the user's message path.
                local_errors = []
                try:
                    yield "event: status\ndata: " + json.dumps({"stage": "local_connect", "message": "Conectez motorul local de inferență."}, ensure_ascii=True) + "\n\n"
                    for kind, node, value in _stream_local_pool(safe, deadline, local_enabled, diagnostics):
                        if kind == "progress":
                            yield "event: progress\ndata: " + json.dumps({"stage": "prompt_processing", **(value or {})}, ensure_ascii=True) + "\n\n"
                        elif kind == "delta":
                            for event in stream_source([value], node):
                                yield event
                        elif kind == "error":
                            local_errors.append(str(node) + ": " + str(value))
                            failure_message = " | ".join(local_errors[-5:])
                            if token_started:
                                yield "event: error\ndata: " + json.dumps({"error": str(value)[:500]}, ensure_ascii=True) + "\n\n"
                                return
                        elif kind == "done":
                            answer = _apply_action_intent(_parse_answer(raw), safe)
                            success = True
                            yield "event: done\ndata: " + json.dumps({"ok": True, "provider": node, "diagnostics": diagnostics, **answer}, ensure_ascii=True) + "\n\n"
                            return
                except Exception as exc:
                    failure_message = str(exc)[:500]
                    yield "event: error\ndata: " + json.dumps({"error": failure_message}, ensure_ascii=True) + "\n\n"
                    return
                if local_errors:
                    failure_message = " | ".join(local_errors[-5:])

                summary = "Nu a fost disponibil niciun motor AI. " + (failure_message or "Verifică disponibilitatea furnizorilor și a motorului local din Admin.")
                yield "event: error\ndata: " + json.dumps({"error": summary[:1800]}, ensure_ascii=True) + "\n\n"
            finally:
                _ai_usage_finish(usage_context, raw, used_provider, success, failure_message, diagnostics)

        return Response(stream_with_context(events()), content_type="text/event-stream; charset=utf-8",
                        headers={"Cache-Control": "no-cache, no-transform", "X-Accel-Buffering": "no",
                                 "Connection": "keep-alive"})

    @app.post("/api/v1/ai/chat/<instance_id>")
    def umn_ai_chat(instance_id):
        if not instance_id_re.fullmatch(instance_id):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        payload = request.get_json(silent=True) or {}
        access = _consume_ai_access_token(instance_id, payload)
        if not access:
            return jsonify(ok=False, error="Tokenul temporar AI lipsește, a expirat sau nu corespunde modului selectat."), 401
        mode, provider_slot = access["mode"], access["provider_slot"]
        providers = _ordered_provider_configs(mode, provider_slot)
        local_enabled = os.environ.get("UMN_AI_LOCAL_ENABLED", "").lower() == "true"
        if not providers and not local_enabled:
            return jsonify(ok=False, error="Asistentul AI nu are niciun motor disponibil în DASHBIRD Admin."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            return jsonify(ok=False, error="Conversația este invalidă sau prea lungă."), 400
        safe, total = [], 0
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
                return jsonify(ok=False, error="Mesaj invalid în conversație."), 400
            content = item.get("content")
            if not isinstance(content, str) or not content.strip() or len(content) > 8000:
                return jsonify(ok=False, error="Mesajul trebuie să conțină între 1 și 8000 de caractere."), 400
            total += len(content)
            safe.append({"role": item["role"], "content": content})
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
        safe.insert(0, {"role": "user", "content": "Context sigur și actual al instanței UMN (datele private și secretele au fost eliminate): " + safe_context + "\n\nDASHBIRD Admin documentation (sanitized):\n" + "\n\n".join(admin_docs)[:10000]})
        usage_context, quota_error = _ai_usage_begin(account_id, safe, mode, provider_slot)
        if quota_error:
            return jsonify(ok=False, error=quota_error, usage=_ai_usage_summary(account_id)), 429
        deadline = time.monotonic() + min(600.0, usage_context["remaining_seconds"])
        failures = []
        for index, entry in enumerate(providers):
            if time.monotonic() >= deadline - 2:
                break
            try:
                remaining = max(1.0, deadline - time.monotonic())
                provider_deadline = min(deadline - 1, time.monotonic() + max(7.0, min(22.0, remaining / max(1, len(providers) - index + 1))))
                raw = "".join(_provider_stream(entry, safe, provider_deadline))
                allowed, _ = _ai_usage_output_allowed(usage_context, raw)
                if not allowed:
                    error = "Ai atins limita lunară de tokenuri AI."
                    _ai_usage_finish(usage_context, raw, entry["provider"], False, error)
                    return jsonify(ok=False, error=error, usage=_ai_usage_summary(account_id)), 429
                answer = _apply_action_intent(_parse_answer(raw), safe)
                _ai_usage_finish(usage_context, raw, entry["provider"], True)
                return jsonify(ok=True, provider=entry["provider"], usage=_ai_usage_summary(account_id), **answer)
            except Exception as exc:
                message = str(exc).replace(entry.get("api_key", ""), "[redacted]")[:500]
                failures.append(entry["provider"] + ": " + message)
        local_raw = ""
        local_provider = "unavailable"
        for kind, node, value in _stream_local_pool(safe, deadline, local_enabled):
            if kind == "delta":
                local_raw += str(value or "")
                local_provider = node
                allowed, _ = _ai_usage_output_allowed(usage_context, local_raw)
                if not allowed:
                    error = "Ai atins limita lunară de tokenuri AI."
                    _ai_usage_finish(usage_context, local_raw, local_provider, False, error)
                    return jsonify(ok=False, error=error, usage=_ai_usage_summary(account_id)), 429
            elif kind == "error":
                failures.append(str(node) + ": " + str(value)[:400])
            elif kind == "done":
                answer = _apply_action_intent(_parse_answer(local_raw), safe)
                _ai_usage_finish(usage_context, local_raw, local_provider, True)
                return jsonify(ok=True, provider=local_provider, usage=_ai_usage_summary(account_id), **answer)
        detail = " | ".join(failures[-5:]) or "No AI backend is configured."
        _ai_usage_finish(usage_context, "", "unavailable", False, detail)
        app.logger.warning("UMN AI synchronous request failed: %s", detail[:1200])
        return jsonify(ok=False, error=detail[:1800], usage=_ai_usage_summary(account_id)), 502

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
