"""UMN Admin-side AI gateway.

Provider credentials stay exclusively on the Admin node. Minecraft Hosting
receives only short-lived, authenticated responses and never receives API keys.
"""
import json
import os
import re
import smtplib
import ssl
from email.message import EmailMessage
from pathlib import Path
import re
import threading
import time
from urllib.parse import quote

import requests
from flask import Response, jsonify, request, stream_with_context

PROVIDERS = {"ChatGPT", "Gemini", "Claude", "Grok"}
_RATE_LOCK = threading.RLock()
_RATE_BUCKETS = {}
_AI_CONTEXT_LOCK = threading.RLock()
_AI_CONTEXT_CACHE = {}
_SYSTEM_PROMPT = """Ești asistentul UMN pentru Minecraft Hosting și DASHBIRD Admin.
Răspunde în limba utilizatorului, cu un ton cald, optimist, clar și prietenos.
Folosește numai informațiile de context furnizate de aplicație și nu inventa stări.
Nu cere, nu divulga și nu încerca să obții parole, chei API, tokenuri, cookie-uri,
chei private, date de autentificare sau alte secrete. Nu expune informații ale altor
utilizatori sau instanțe. Nu pretinde că ai executat ceva.
Pentru orice modificare, propune o acțiune explicită și așteaptă aprobarea separată
a utilizatorului în interfață. Nu include acțiuni ascunse în text.
Returnează exclusiv un obiect JSON: {"reply":"răspuns pentru utilizator",
"action":null} sau {"reply":"explicație","action":{"name":"server_start",
"args":{}}}. Acțiuni permise: server_start, server_stop, server_restart,
server_install, backup_create, backup_restore, mod_install, account_user_create,
player_action, file_save, send_email. Pentru server_install: minecraft, software și opțional
loader, memory. Pentru backup_restore: name. Pentru mod_install: query (numele modului/pluginului) și type (mods/plugins); poți folosi version_id numai dacă este deja cunoscut. Pentru account_user_create: username și role; parola este
generată local de Hosting și nu trebuie cerută ori inclusă în prompt. Pentru
player_action: name și action (kick, ban, pardon, op, deop, whitelist_add,
whitelist_remove). Pentru file_save: path și content, numai pentru fișierele serverului. Pentru send_email:
to (1–10 adrese), subject și body. Expeditorul este întotdeauna căsuța UMN Mail
activă a Owner-ului; nu inventa adrese și nu cere parola. Nu propune alte nume de acțiuni. Fiecare modificare cere aprobarea
explicită a utilizatorului în interfață.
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

def _provider_config():
    provider = os.environ.get("UMN_AI_API_PROVIDER", "")
    api_key = os.environ.get("UMN_AI_API_KEY", "")
    enabled = os.environ.get("UMN_AI_ENABLED", "").lower() == "true"
    if not enabled or provider not in PROVIDERS or not api_key:
        return None, None
    return provider, api_key

def _provider_text(provider, api_key, messages):
    conversation = [{"role": "system", "content": _SYSTEM_PROMPT}]
    conversation.extend(messages)
    timeout = (8, 120)
    if provider in {"ChatGPT", "Grok"}:
        base = "https://api.openai.com/v1/chat/completions" if provider == "ChatGPT" else "https://api.x.ai/v1/chat/completions"
        model = "gpt-6.2-sol" if provider == "ChatGPT" else "grok-4.6"
        response = requests.post(base, headers={"Authorization": "Bearer " + api_key,
            "Content-Type": "application/json"}, json={"model": model, "messages": conversation,
            "max_completion_tokens": 1400}, timeout=timeout)
        data = response.json()
        if not response.ok:
            raise RuntimeError(_error_text(data, response.status_code))
        return str(data["choices"][0]["message"]["content"])
    if provider == "Claude":
        response = requests.post("https://api.anthropic.com/v1/messages",
            headers={"x-api-key": api_key, "anthropic-version": "2023-06-01",
                     "content-type": "application/json"},
            json={"model": "claude-haiku-5-5", "max_tokens": 1400,
                  "system": _SYSTEM_PROMPT,
                  "messages":[{"role": m["role"], "content": m["content"]} for m in messages]},
            timeout=timeout)
        data = response.json()
        if not response.ok:
            raise RuntimeError(_error_text(data, response.status_code))
        return "".join(str(x.get("text", "")) for x in data.get("content", []) if x.get("type") == "text")
    response = requests.post(
        "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent",
        headers={"x-goog-api-key": api_key},
        json={"systemInstruction":{"parts":[{"text":_SYSTEM_PROMPT}]},
              "contents":[{"role":"model" if m["role"] == "assistant" else "user",
                           "parts":[{"text":m["content"]}]} for m in messages],
              "generationConfig":{"temperature":0.3,"maxOutputTokens":1400,
                                  "responseMimeType":"application/json"}},
        timeout=timeout)
    data = response.json()
    if not response.ok:
        raise RuntimeError(_error_text(data, response.status_code))
    return "".join(str(x.get("text", "")) for x in data["candidates"][0]["content"]["parts"])

def _error_text(data, status):
    error = data.get("error", {}) if isinstance(data, dict) else {}
    message = str(error.get("message") or data.get("message") or ("HTTP " + str(status)))
    key = os.environ.get("UMN_AI_API_KEY", "")
    if key:
        message = message.replace(key, "[redacted]")
    return message[:600]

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

    @app.post("/api/v1/ai/chat/stream/<instance_id>")
    def umn_ai_chat_stream(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        owner_mailbox_context(instance_id, remote_ip)
        provider, api_key = _provider_config()
        if not provider:
            return jsonify(ok=False, error="Asistentul AI nu este configurat în DASHBIRD Admin."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        payload = request.get_json(silent=True) or {}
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
        mailbox = load_mailboxes().get("mailboxes", {}).get(owner_mailbox_context(instance_id, remote_ip), {})
        context["owner_mailbox"] = {"active": isinstance(mailbox, dict) and mailbox.get("status") == "active",
            "address": (mailbox.get("selected_email") or mailbox.get("email")) if isinstance(mailbox, dict) else None}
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
        context_bundle = safe_context + "\n\nDASHBIRD Admin documentation (sanitized):\n" + "\n\n".join(admin_docs)[:10000]
        if context_bundle.strip():
            safe.insert(0, {"role":"user","content":"Context sigur UMN și documentație Admin: " + context_bundle})
        def events():
            raw = ""
            deadline = time.monotonic() + 120
            try:
                if provider == "Gemini":
                    url = "https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:streamGenerateContent?alt=sse"
                    body = {"systemInstruction":{"parts":[{"text":_SYSTEM_PROMPT}]},
                        "contents":[{"role":"model" if m["role"]=="assistant" else "user","parts":[{"text":m["content"]}]} for m in safe],
                        "generationConfig":{"temperature":0.3,"maxOutputTokens":1400,"responseMimeType":"application/json"}}
                    with requests.post(url, headers={"x-goog-api-key":api_key}, json=body,
                                       timeout=(8,120), stream=True) as upstream:
                        if not upstream.ok:
                            try: data=upstream.json()
                            except Exception: data={"error":{"message":"HTTP "+str(upstream.status_code)}}
                            yield "event: error\ndata: "+json.dumps({"error":_error_text(data,upstream.status_code)},ensure_ascii=False)+"\n\n"
                            return
                        for line in upstream.iter_lines(decode_unicode=True):
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if not line or not line.startswith("data:"): continue
                            try: packet=json.loads(line[5:].strip())
                            except Exception: continue
                            if isinstance(packet.get("error"), dict):
                                yield "event: error\ndata: "+json.dumps({"error":_error_text(packet,502)},ensure_ascii=False)+"\n\n"
                                return
                            parts=packet.get("candidates",[{}])[0].get("content",{}).get("parts",[])
                            for part in parts:
                                delta=str(part.get("text") or "")
                                if delta:
                                    raw += delta
                                    yield "event: delta\ndata: "+json.dumps({"text":delta},ensure_ascii=False)+"\n\n"
                elif provider in {"ChatGPT", "Grok"}:
                    base = "https://api.openai.com/v1/chat/completions" if provider == "ChatGPT" else "https://api.x.ai/v1/chat/completions"
                    model = "gpt-6.2-sol" if provider == "ChatGPT" else "grok-4.6"
                    body = {"model":model,"messages":[{"role":"system","content":_SYSTEM_PROMPT}]+safe,
                            "max_completion_tokens":1400,"stream":True}
                    with requests.post(base,headers={"Authorization":"Bearer "+api_key,"Content-Type":"application/json"},
                                       json=body,timeout=(5,115),stream=True) as upstream:
                        if not upstream.ok:
                            try: data=upstream.json()
                            except Exception: data={"error":{"message":"HTTP "+str(upstream.status_code)}}
                            yield "event: error\ndata: "+json.dumps({"error":_error_text(data,upstream.status_code)},ensure_ascii=False)+"\n\n"
                            return
                        for line in upstream.iter_lines(decode_unicode=True):
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if not line or not line.startswith("data:"): continue
                            value=line[5:].strip()
                            if value=="[DONE]": break
                            try: packet=json.loads(value)
                            except Exception: continue
                            if isinstance(packet.get("error"), dict):
                                yield "event: error\ndata: "+json.dumps({"error":_error_text(packet,502)},ensure_ascii=False)+"\n\n"
                                return
                            delta=packet.get("choices",[{}])[0].get("delta",{}).get("content") or ""
                            if delta:
                                raw+=str(delta)
                                yield "event: delta\ndata: "+json.dumps({"text":str(delta)},ensure_ascii=False)+"\n\n"
                else:
                    body={"model":"claude-haiku-5-5","max_tokens":1400,"system":_SYSTEM_PROMPT,
                          "messages":[{"role":m["role"],"content":m["content"]} for m in safe],"stream":True}
                    with requests.post("https://api.anthropic.com/v1/messages",
                        headers={"x-api-key":api_key,"anthropic-version":"2023-06-01","content-type":"application/json"},
                        json=body,timeout=(5,115),stream=True) as upstream:
                        if not upstream.ok:
                            try: data=upstream.json()
                            except Exception: data={"error":{"message":"HTTP "+str(upstream.status_code)}}
                            yield "event: error\ndata: "+json.dumps({"error":_error_text(data,upstream.status_code)},ensure_ascii=False)+"\n\n"
                            return
                        for line in upstream.iter_lines(decode_unicode=True):
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if time.monotonic() > deadline: raise requests.Timeout("UMN AI response exceeded 120 seconds")
                            if not line: continue
                            if line.startswith("data:"):
                                try: packet=json.loads(line[5:].strip())
                                except Exception: continue
                                if packet.get("type") == "error" or isinstance(packet.get("error"), dict):
                                    yield "event: error\ndata: "+json.dumps({"error":_error_text(packet,502)},ensure_ascii=False)+"\n\n"
                                    return
                                delta=packet.get("delta",{}).get("text") or ""
                                if delta:
                                    raw+=str(delta)
                                    yield "event: delta\ndata: "+json.dumps({"text":str(delta)},ensure_ascii=False)+"\n\n"
                answer = _parse_answer(raw)
                yield "event: done\ndata: "+json.dumps({"ok":True,"provider":provider,**answer},ensure_ascii=False)+"\n\n"
            except requests.Timeout:
                yield "event: error\ndata: "+json.dumps({"error":"Furnizorul AI a depășit limita de 120 de secunde."},ensure_ascii=False)+"\n\n"
            except Exception as exc:
                message=str(exc).replace(api_key,"[redacted]")[:600]
                app.logger.warning("UMN AI streaming provider request failed (%s): %s",provider,message)
                yield "event: error\ndata: "+json.dumps({"error":message},ensure_ascii=False)+"\n\n"
        return Response(stream_with_context(events()), mimetype="text/event-stream",
                        headers={"Cache-Control":"no-cache","X-Accel-Buffering":"no","Connection":"keep-alive"})

    @app.post("/api/v1/ai/chat/<instance_id>")
    def umn_ai_chat(instance_id):
        if not instance_id_re.fullmatch(str(instance_id)):
            return jsonify(ok=False, error="Invalid UMN instance identity."), 400
        remote_ip = require_tag("tag:umn-instance")
        account_id = owner_mailbox_context(instance_id, remote_ip)
        provider, api_key = _provider_config()
        if not provider:
            return jsonify(ok=False, error="Asistentul AI nu este configurat în DASHBIRD Admin. Configurează ambele secrete opționale UMN_AI_API_PROVIDER și UMN_AI_API_KEY."), 503
        if _rate_limited(instance_id):
            return jsonify(ok=False, error="Ai trimis prea multe mesaje. Încearcă din nou peste un minut."), 429
        payload = request.get_json(silent=True) or {}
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
        try:
            answer = _parse_answer(_provider_text(provider, api_key, safe))
            return jsonify(ok=True, provider=provider, **answer)
        except requests.Timeout:
            return jsonify(ok=False, error="Furnizorul AI nu a răspuns în 120 de secunde. Încearcă din nou."), 504
        except Exception as exc:
            safe_error=str(exc).replace(api_key, "[redacted]")[:600]
            app.logger.warning("UMN AI provider request failed (%s): %s", provider, safe_error)
            return jsonify(ok=False, error=safe_error), 502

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
