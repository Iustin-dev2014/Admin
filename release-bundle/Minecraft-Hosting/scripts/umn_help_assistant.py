"""UMN Help assistant UI/API. AI keys are never stored or received here."""
import html
import ipaddress
import json
import os
import re
import secrets
import sqlite3
import time
from pathlib import Path
from urllib.parse import quote, urlparse

import requests
from requests.adapters import HTTPAdapter
from flask import Blueprint, Response, jsonify, redirect, request, session, stream_with_context

_AI_HTTP_ADAPTER = HTTPAdapter(pool_connections=8, pool_maxsize=32, max_retries=0, pool_block=False)


def _ai_http_request(method, url, *, json=None, params=None, headers=None, timeout=None, stream=False):
    """Reuse a thread-safe urllib3 keep-alive pool for every private Admin AI hop."""
    request_headers = {"Connection": "keep-alive", "Accept-Encoding": "identity",
                       "User-Agent": "UMN-Hosting-AI/1.0"}
    request_headers.update(headers or {})
    prepared = requests.Request(method, url, params=params, json=json, headers=request_headers).prepare()
    return _AI_HTTP_ADAPTER.send(prepared, stream=stream, timeout=timeout,
                                 verify=True, cert=None, proxies={})


def _compact_ai_context(context, messages, max_knowledge_chars=400):
    """Keep live instance facts and retrieve only a small, query-relevant docs slice."""
    if not isinstance(context, dict):
        return {}
    compact = dict(context)
    # The full action registry is served separately by Admin; do not duplicate it in the prompt.
    compact.pop("available_approved_actions", None)
    knowledge = compact.get("knowledge")
    if not isinstance(knowledge, str) or not knowledge.strip():
        return compact
    query = " ".join(
        str(item.get("content") or "")
        for item in (messages if isinstance(messages, list) else [])
        if isinstance(item, dict) and item.get("role") == "user"
    )[-4000:].lower()
    terms = set(re.findall(r"[a-z0-9ăâîșț]{3,}", query))
    chunks = [part.strip() for part in re.split(r"\n\s*\n", knowledge) if part.strip()]
    ranked = []
    for index, chunk in enumerate(chunks):
        words = set(re.findall(r"[a-z0-9ăâîșț]{3,}", chunk.lower()))
        score = len(terms & words)
        ranked.append((score, index, chunk))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    selected = []
    used = 0
    for score, index, chunk in ranked:
        if selected and score <= 0:
            continue
        remaining = max_knowledge_chars - used
        if remaining <= 0:
            break
        piece = chunk[:remaining].strip()
        if piece:
            selected.append((index, piece))
            used += len(piece) + 2
        if used >= max_knowledge_chars:
            break
    if not selected and chunks:
        selected = [(0, chunks[0][:max_knowledge_chars])]
    compact["knowledge"] = "\n\n".join(piece for _, piece in sorted(selected))[:max_knowledge_chars]
    return compact


def _compact_ai_messages(messages, max_user_chars=1600, max_assistant_chars=450):
    """Keep the current request and only the immediately relevant prior assistant turn."""
    if not isinstance(messages, list):
        return []
    compact = []
    for item in messages[-2:]:
        if not isinstance(item, dict) or item.get("role") not in {"user", "assistant"}:
            continue
        content = item.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        limit = max_user_chars if item["role"] == "user" else max_assistant_chars
        compact.append({"role": item["role"], "content": content[-limit:]})
    return compact



_PENDING_TTL = 180
_PAGE = r"""<!doctype html>
<html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="color-scheme" content="dark"><title>Need Help? · UMN</title>
<style>
:root{color-scheme:dark;--bg:#08111f;--panel:#111f33;--line:#29415f;--text:#edf5ff;--muted:#9bb0c9;--cyan:#5be3f4;--green:#57e6a4;--red:#ff7f91}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(ellipse at 15% 0,#1b3d61 0,transparent 42%),var(--bg);color:var(--text);font:15px system-ui;min-height:100vh}
main{width:min(980px,94vw);margin:28px auto;padding:16px}.top{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
h1{font-size:clamp(26px,5vw,38px);margin:8px 0}.sub{color:var(--muted);line-height:1.55}.panel{background:#101f33ed;border:1px solid var(--line);border-radius:18px;padding:18px;margin:16px 0;box-shadow:0 18px 55px #0005}
#chat{height:min(56vh,620px);overflow:auto;display:flex;flex-direction:column;gap:12px;padding:4px}
.msg{max-width:88%;white-space:pre-wrap;overflow-wrap:anywhere;padding:13px 15px;border-radius:14px;line-height:1.5}
.user{align-self:flex-end;background:#164a66}.assistant{align-self:flex-start;background:#1a2c44;border:1px solid #2a4260}
.composer{display:flex;gap:10px;align-items:stretch}.composer textarea{flex:1;min-width:0;min-height:64px;resize:vertical;background:#081526;color:var(--text);border:1px solid #34516e;border-radius:12px;padding:12px;font:inherit}
button{border:0;border-radius:11px;padding:11px 16px;font:600 14px system-ui;cursor:pointer;background:#247ac0;color:white}button:disabled{opacity:.5;cursor:wait}.secondary{background:#263b55}.allow{background:#13875e}.deny{background:#7c3346}
.action{border:1px solid #9a7a36;background:#2c281b;border-radius:14px;padding:14px;margin:8px 0}.action p{color:#f3d89b}
.msg.assistant.live{position:relative;min-height:44px}
.live-meter{margin-top:10px;padding:10px 11px;background:#0b1a2c;border:1px solid #34516e;border-radius:10px;min-width:min(520px,78vw)}
.live-meter-head{display:flex;justify-content:space-between;gap:12px;align-items:center;font-size:12px;color:#b9d1e8}
.live-track{height:9px;background:#263a55;border-radius:20px;overflow:hidden;margin:8px 0}
.live-track i{display:block;height:100%;width:0;background:linear-gradient(90deg,#35d5bd,#6c8cff);transition:width .18s}
.live-track.indeterminate i{width:32%;animation:umn-gpu-indeterminate 1.35s ease-in-out infinite}
@keyframes umn-gpu-indeterminate{0%{transform:translateX(-110%)}100%{transform:translateX(330%)}}
.live-stats{font-size:11px;color:#9bb0c9;line-height:1.55;overflow-wrap:anywhere}
.live-answer{white-space:pre-wrap;overflow-wrap:anywhere}
.typing-dots{display:inline-flex;align-items:center;gap:5px;min-width:42px}
.typing-dots i{width:7px;height:7px;border-radius:50%;background:var(--cyan);opacity:.45;animation:umn-dot-bounce 1.05s infinite ease-in-out}
.typing-dots i:nth-child(2){animation-delay:.15s}.typing-dots i:nth-child(3){animation-delay:.3s}
@keyframes umn-dot-bounce{0%,80%,100%{transform:translateY(0);opacity:.4}40%{transform:translateY(-5px);opacity:1}}
@media(prefers-reduced-motion:reduce){.typing-dots i{animation:none;opacity:1}}
.usagebar{height:8px;background:#263a55;border-radius:20px;overflow:hidden;margin-top:6px}.usagebar i{display:block;height:100%;width:0;background:linear-gradient(90deg,#35d5bd,#6c8cff)}.status{min-height:22px;color:var(--muted);margin-top:8px}.pill{border:1px solid #3c5976;border-radius:999px;padding:5px 10px;color:#b8d5ef;font-size:12px}
a{color:var(--cyan)}@media(max-width:600px){main{padding:8px}.panel{padding:12px}.composer{flex-direction:column}.msg{max-width:96%}}
</style></head><body><main>
<div class="top"><div><div class="pill">UMN · SMART ASSISTANT</div><h1>✨ Need Help?</h1><p class="sub">Întreabă orice despre Minecraft Hosting și DASHBIRD Admin. Asistentul poate propune operațiuni, dar nu modifică nimic fără aprobarea ta explicită.</p></div><button class="secondary" onclick="location.href='/'">← Dashboard</button></div>
<section class="panel"><div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px"><button class="secondary" onclick="newChat()">＋ Chat nou</button><button class="secondary" onclick="loadChats()">↻ Reîncarcă istoricul</button><select id="savedChats" aria-label="Conversații salvate" onchange="openChat(this.value)" style="flex:1;min-width:180px;background:#081526;color:var(--text);border:1px solid #34516e;border-radius:10px;padding:10px"><option value="">Conversații salvate…</option></select><button class="deny" onclick="deleteChat()">Șterge chat</button></div><div id="aiControls" style="display:flex;gap:12px;flex-wrap:wrap;align-items:end;margin:0 0 14px;padding:12px;background:#0b192b;border:1px solid #29415f;border-radius:12px">
<label style="display:grid;gap:6px;min-width:190px;flex:1">Motor AI
<select id="aiMode" style="background:#081526;color:var(--text);border:1px solid #34516e;border-radius:9px;padding:10px;font:inherit">
<option value="cloud">AI cloud · furnizor configurat în Admin</option><option value="local">AI local · llama.cpp pe Admin</option>
</select></label>
<label id="providerWrap" style="display:grid;gap:6px;min-width:220px;flex:1">Cheie cloud
<select id="providerSlot" style="background:#081526;color:var(--text);border:1px solid #34516e;border-radius:9px;padding:10px;font:inherit"></select></label>
<label id="localModelWrap" hidden style="display:none;gap:6px;min-width:220px;flex:1">Model AI local
<select id="localModel" style="background:#081526;color:var(--text);border:1px solid #34516e;border-radius:9px;padding:10px;font:inherit">
<option value="qwen3:4b">Qwen3-4B</option><option value="gemma4:e2b">Gemma 4 E2B</option><option value="qwen35:4b">Qwen3.5-4B · Disponibil parțial</option>
</select></label>
<label id="computeTargetWrap" style="display:grid;gap:6px;min-width:150px;flex:1">Execuție locală
<select id="computeTarget" style="background:#081526;color:var(--text);border:1px solid #34516e;border-radius:9px;padding:10px;font:inherit"><option value="auto">Automat</option><option value="cpu">CPU</option><option value="gpu">GPU</option></select></label>
<label id="computeDeviceWrap" hidden style="display:none;gap:6px;min-width:220px;flex:1">Dispozitiv GPU
<select id="computeDevice" disabled style="background:#081526;color:var(--text);border:1px solid #34516e;border-radius:9px;padding:10px;font:inherit"><option value="">Niciun GPU de inferență online</option></select></label>
<span id="aiAvailability" class="sub" style="font-size:12px;min-width:100%;margin:0">Verific disponibilitatea motoarelor AI…</span>
</div>
<section id="usagePanel" class="panel" style="margin:14px 0;padding:14px;background:#0b192b;border:1px solid #29415f;border-radius:12px">
<div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center"><strong>📊 Consumul AI lunar</strong><button id="billingButton" type="button" class="secondary">Billing and usage ↗</button><button id="maxStudioButton" type="button" class="secondary" hidden>UMN MAX Studio ✨</button><span id="usageReset" class="sub" style="font-size:12px">Se încarcă…</span></div>
<div class="usage-grid" style="display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:12px">
<div><div class="sub">Mesaje</div><strong id="usageMessages">—</strong><div class="usagebar"><i id="usageMessagesBar"></i></div></div>
<div><div class="sub">Tokenuri estimate</div><strong id="usageTokens">—</strong><div class="usagebar"><i id="usageTokensBar"></i></div></div>
<div><div class="sub">Procesare</div><strong id="usageMinutes">—</strong><div class="usagebar"><i id="usageMinutesBar"></i></div></div>
</div><p id="usageNotice" class="sub" style="margin:10px 0 0;font-size:12px"></p>
<a href="mailto:admin@admin.umn.internal?subject=Solicitare%20cot%C4%83%20suplimentar%C4%83%20AI" style="display:inline-block;margin-top:8px">Solicită o cotă suplimentară</a>
</section>
<div id="localAiWarning" hidden role="dialog" aria-modal="true" aria-labelledby="localAiWarningTitle" style="position:fixed;inset:0;z-index:9999;background:#020812dd;display:none;align-items:center;justify-content:center;padding:18px">
<div style="width:min(520px,96vw);background:#13243a;border:1px solid #52708f;border-radius:18px;padding:22px;box-shadow:0 24px 80px #000b">
<h2 id="localAiWarningTitle" style="margin:0 0 12px">⚠️ Atenție la utilizarea AI-ului local</h2>
<p style="line-height:1.6;color:#d7e6f5">AI-ul local rulează pe infrastructura UMN prin DASHBIRD Admin. Utilizarea intensivă sau abuzivă poate consuma resurse și poate genera costuri în contul UMN. Admin poate monitoriza utilizarea pentru protejarea infrastructurii. Folosește-l responsabil.</p>
<div style="display:flex;gap:10px;justify-content:flex-end;flex-wrap:wrap;margin-top:18px"><button id="cancelLocalAi" class="secondary" type="button">Anulează</button><button id="acceptLocalAi" class="allow" type="button">Înțeleg · Folosește AI local</button></div>
</div></div>
<div id="chat" aria-live="polite"><div class="msg assistant">Salut! 😊 Sunt asistentul UMN. Te pot ajuta cu serverul, configurarea, modurile și funcțiile disponibile. Spune-mi ce vrei să faci!</div></div>
<div class="composer"><textarea id="prompt" maxlength="8000" placeholder="Scrie întrebarea ta..."></textarea><button id="send" type="button">Trimite ↗</button></div><div id="status" class="status" role="status"></div>
<p class="sub" style="font-size:12px">Datele trimise furnizorului AI includ doar mesajele conversației și contextul tehnic minim al instanței. Cheile, parolele, tokenurile și secretele Admin nu sunt transmise.</p>
</section></main>
<script>
const csrf={{ csrf|tojson }};
let history=[];let chatId='';let chatTitle='Conversație nouă';let turns=0;let contextRefreshPending=true;
const chat=document.getElementById('chat'),statusEl=document.getElementById('status'),send=document.getElementById('send'),promptEl=document.getElementById('prompt');
const aiMode=document.getElementById('aiMode'),providerSlot=document.getElementById('providerSlot'),providerWrap=document.getElementById('providerWrap'),localModel=document.getElementById('localModel'),localModelWrap=document.getElementById('localModelWrap'),aiAvailability=document.getElementById('aiAvailability'),localWarning=document.getElementById('localAiWarning'),computeTarget=document.getElementById('computeTarget'),computeDevice=document.getElementById('computeDevice'),computeDeviceWrap=document.getElementById('computeDeviceWrap');
const fmt=n=>new Intl.NumberFormat('ro-RO').format(Number(n)||0);
let localAiAvailable=false,hasPremiumPlan=false,providerSlots=[],localModels=[],distributedStatus='';
async function loadAiOptions(){
 try{
  const r=await fetch('/api/help/ai/options');const d=await r.json();
  if(!r.ok||!d.ok)throw Error(d.error||'Configurarea motoarelor AI nu este disponibilă');
  providerSlots=d.providers||[];localModels=Array.isArray(d.local_models)?d.local_models:[];
  const gpuDevices=Array.isArray(d.compute_devices)?d.compute_devices:[];
  const previousModel=String(localModel.value||'');
  const previousDevice=String(computeDevice.value||'');
  const gpuOption=[...computeTarget.options].find(option=>option.value==='gpu');
  const refreshGpuDevices=()=>{
   const selectedModel=String(localModel.value||'');
   const compatible=gpuDevices.filter(device=>{
    const models=Array.isArray(device.models)?device.models:[device.model];
    return models.includes(selectedModel)||(!models.filter(Boolean).length&&device.source==='dashbird-colab');
   });
   computeDevice.replaceChildren();
   for(const device of compatible){
    const models=Array.isArray(device.models)?device.models:[device.model];
    const ready=device.online!==false&&device.inference_ready!==false&&models.includes(selectedModel);
    const state=device.online===false?' · OFFLINE':(device.inference_ready===false?' · VERIFYING AI':'');
    const option=new Option((device.label||device.id)+' · '+device.backend+state,device.id);
    option.disabled=!ready;computeDevice.add(option);
   }
   const readyDevices=compatible.filter(device=>{
    const models=Array.isArray(device.models)?device.models:[device.model];
    return device.online!==false&&device.inference_ready!==false&&models.includes(selectedModel);
   });
   if(readyDevices.some(device=>String(device.id)===previousDevice))computeDevice.value=previousDevice;
   else if(readyDevices.length)computeDevice.value=String(readyDevices[0].id);
   if(!compatible.length)computeDevice.add(new Option('Niciun GPU raportat pentru modelul selectat',''));
   computeDevice.disabled=!readyDevices.length;
   if(gpuOption)gpuOption.disabled=!readyDevices.length;
   if(!readyDevices.length&&computeTarget.value==='gpu'){computeTarget.value='auto';computeTarget.dispatchEvent(new Event('change'));}
  };
  computeTarget.onchange=()=>{computeDeviceWrap.hidden=computeTarget.value!=='gpu';computeDeviceWrap.style.display=computeTarget.value==='gpu'?'grid':'none'};
  computeDeviceWrap.hidden=computeTarget.value!=='gpu';computeDeviceWrap.style.display=computeTarget.value==='gpu'?'grid':'none';
  localModel.replaceChildren();
  for(const item of localModels){
   const label=(item.label||item.id)+(item.requires_premium&&!hasPremiumPlan?' · Disponibil parțial':(item.available?' · disponibil':' · indisponibil'));
   const option=new Option(label,String(item.id));option.disabled=!item.available;localModel.add(option);
  }
  if(!localModels.length){
   localModel.add(new Option('Modelele locale nu au fost raportate de Admin','qwen3:4b'));
   localModel.options[0].disabled=true;
  }
  const firstLocal=localModels.find(x=>x.available);
  if(localModels.some(x=>String(x.id)===previousModel&&x.available))localModel.value=previousModel;
  else if(firstLocal)localModel.value=String(firstLocal.id);
  localModel.onchange=refreshGpuDevices;
  refreshGpuDevices();
  localAiAvailable=!!d.local_available&&!!firstLocal;
  aiMode.querySelector('option[value="local"]').disabled=!localAiAvailable;
  providerSlot.replaceChildren();
  for(const slot of providerSlots){
   const label=slot.configured?('Cheia '+slot.slot+' · '+slot.provider):('Cheia '+slot.slot+' · Neconfigurată');
   const option=new Option(label,String(slot.slot));option.disabled=!slot.configured;providerSlot.add(option);
  }
  const first=providerSlots.find(x=>x.configured);if(first)providerSlot.value=String(first.slot);
  const workerCount=Number(d.distributed_worker_count||0),workerGpuCount=Number(d.distributed_worker_gpu_count||0);
  const workerStatus=workerCount?' · Distributed AI: '+workerCount+' runner activ(e), '+workerGpuCount+' cu GPU · buget adaptiv 80% ocupat / 90% liber':' · Distributed AI: așteaptă runner activ';
  distributedStatus=workerStatus;
  aiAvailability.textContent='Cloud: '+providerSlots.filter(x=>x.configured).length+'/10 chei configurate · Local: '+(localAiAvailable?'Qwen3-4B / Gemma 4 E2B disponibile':'modelele locale indisponibile')+workerStatus;
  if(!first){aiAvailability.textContent='Nicio cheie cloud configurată. AI local poate fi selectat numai când llama.cpp este disponibil pe Admin.'+distributedStatus;}
  refreshAiMode();
 }catch(e){aiAvailability.textContent='Nu am putut încărca opțiunile AI: '+e.message;}
}
function renderAiUsage(u){
 const limits=u.limits||{},used=u.used||{},remaining=u.remaining||{};
 const fmt=n=>new Intl.NumberFormat('ro-RO').format(n||0);
 const set=(id,value)=>{const node=document.getElementById(id);if(node)node.textContent=value};
 const bar=(id,value,limit)=>{const node=document.getElementById(id);if(node)node.style.width=Math.min(100,limit?value/limit*100:0)+'%'};
 set('usageMessages',fmt(used.messages)+' / '+fmt(limits.messages));
 set('usageTokens',fmt(used.tokens)+' / '+fmt(limits.tokens));
 set('usageMinutes',(Number(used.processing_seconds||0)/60).toFixed(1)+' / '+(Number(limits.processing_seconds||0)/60).toFixed(0)+' min');
 bar('usageMessagesBar',used.messages,limits.messages);bar('usageTokensBar',used.tokens,limits.tokens);bar('usageMinutesBar',used.processing_seconds,limits.processing_seconds);
 const reset=u.reset_at?new Date(u.reset_at).toLocaleString('ro-RO'):'—';
 set('usageReset','Resetare: '+reset);
 const exhausted=u.exhausted||[];
 const premium=u.premium&&u.premium.active?u.premium:null;
 hasPremiumPlan=!!premium;
 const qwen35Option=[...localModel.options].find(x=>x.value==='qwen35:4b');
 if(qwen35Option)qwen35Option.textContent='Qwen3.5-4B'+(hasPremiumPlan?' · disponibil':' · Disponibil parțial');
 const availability=exhausted.length?'Limită epuizată ('+exhausted.join(', ')+'). Asistentul AI este oprit până la resetare sau majorarea cotei.':'Disponibil: '+fmt(remaining.messages)+' mesaje · '+fmt(remaining.tokens)+' tokenuri · '+(Number(remaining.processing_seconds||0)/60).toFixed(1)+' minute.';
 set('usageNotice',(premium?'✨ UMN '+(String(premium.plan||'').startsWith('max_')?'MAX':'Premium')+' ACTIV · cote suplimentare rămase: '+fmt(premium.remaining.messages)+' mesaje · '+fmt(premium.remaining.tokens)+' tokenuri · '+(Number(premium.remaining.processing_seconds||0)/60).toFixed(1)+' minute. ':'')+availability);
  const maxButton=document.getElementById('maxStudioButton');if(maxButton)maxButton.hidden=!(premium&&String(premium.plan||'').startsWith('max_'));
}
async function loadAiUsage(){
 try{const r=await fetch('/api/help/ai/usage',{cache:'no-store'});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Consumul AI nu este disponibil');renderAiUsage(d.usage)}
 catch(e){document.getElementById('usageNotice').textContent='Nu am putut încărca consumul AI: '+e.message}
}
async function openAiBilling(){
 const popup=window.open('about:blank','umn-ai-billing','popup,width=1180,height=900');
 if(!popup){document.getElementById('usageNotice').textContent='Permite ferestrele pop-up pentru Billing and Usage.';return}
 const button=document.getElementById('billingButton');button.disabled=true;
 try{const r=await fetch('/api/help/ai/billing/open',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:'{}'});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Billing and Usage nu este disponibil.');popup.location.replace(d.url)}
 catch(e){popup.close();document.getElementById('usageNotice').textContent=e.message}
 finally{button.disabled=false}
}
document.getElementById('billingButton').addEventListener('click',openAiBilling);
document.getElementById('maxStudioButton').addEventListener('click',()=>{window.open('/help/max-studio','umn-max-studio','popup,width=1180,height=900')});
function refreshAiMode(){
 const local=aiMode.value==='local';
 providerWrap.hidden=local;providerWrap.style.display=local?'none':'grid';
 localModelWrap.hidden=!local;localModelWrap.style.display=local?'grid':'none';
 if(local){
  const selected=localModels.find(x=>String(x.id)===localModel.value);
  const label=selected?.label||localModel.value;
  aiAvailability.textContent=(selected?.available?label+' disponibil pentru inferență.':label+' indisponibil; selectează un model activ.')+distributedStatus;
 }else{
  aiAvailability.textContent='Cloud: '+providerSlots.filter(x=>x.configured).length+'/10 chei configurate · Local: '+(localAiAvailable?'Qwen3-4B / Gemma 4 E2B disponibile':'indisponibil')+distributedStatus;
 }
}
localModel.addEventListener('change',refreshAiMode);
aiMode.addEventListener('change',()=>{
 if(aiMode.value==='local'){
  aiMode.value='cloud';localWarning.hidden=false;localWarning.style.display='flex';
 }else refreshAiMode();
});
document.getElementById('cancelLocalAi').addEventListener('click',()=>{localWarning.hidden=true;localWarning.style.display='none';aiMode.value='cloud';refreshAiMode()});
document.getElementById('acceptLocalAi').addEventListener('click',()=>{
 localWarning.hidden=true;localWarning.style.display='none';aiMode.value='local';refreshAiMode();
});
function chatIsPinned(){return chat.scrollHeight-chat.scrollTop-chat.clientHeight<140}
function keepChatPinned(wasPinned){if(wasPinned)chat.scrollTop=chat.scrollHeight}
function bubble(text,who){const pinned=chatIsPinned();const el=document.createElement('div');el.className='msg '+who;el.textContent=text;chat.appendChild(el);if(pinned)chat.scrollTop=chat.scrollHeight;return el}
async function openHelp(){try{const r=await fetch('/api/help/dashboard-url');const d=await r.json();if(r.ok&&d.dashboard_url){const target=new URL('/help',d.dashboard_url);location.assign(target.href);return}}catch(e){}location.assign('/help')}
function inspectCard(action,result){
  const pinned=chatIsPinned();const box=document.createElement('div');box.className='action';box.style.borderColor='#347c91';box.style.background='#10283a';
  const title=document.createElement('strong');title.textContent='🔎 Verificare efectuată · '+String(action.name||'UMN');box.appendChild(title);
  const pre=document.createElement('pre');pre.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;max-height:300px;overflow:auto;background:#081526;padding:12px;border-radius:9px;margin:10px 0 0;font:12px ui-monospace,monospace';
  let rendered='';try{rendered=JSON.stringify(result,null,2)}catch(e){rendered=String(result||'')}
  pre.textContent=rendered.length>6500?rendered.slice(0,6500)+'\n… rezultat trunchiat':rendered;
  box.appendChild(pre);chat.appendChild(box);keepChatPinned(pinned);
 }
 function oneTimeSecretCard(label,value){
 const pinned=chatIsPinned();const box=document.createElement('div');box.className='action';box.style.borderColor='#1c9270';box.style.background='#102d2b';
 const title=document.createElement('strong');title.textContent='🔐 '+(label||'Secret afișat o singură dată');box.appendChild(title);
 const code=document.createElement('pre');code.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;font:14px ui-monospace,monospace;background:#081c1b;padding:12px;border-radius:8px;user-select:all';code.textContent=value;box.appendChild(code);
 const copy=document.createElement('button');copy.className='secondary';copy.textContent='Copiază';copy.onclick=async()=>{try{await navigator.clipboard.writeText(value);copy.textContent='Copiat ✓'}catch(e){copy.textContent='Selectează textul pentru copiere'}};box.appendChild(copy);
 const note=document.createElement('p');note.textContent='Nu închide sau reîncarcă pagina înainte să salvezi această parolă. Ea nu este adăugată în istoricul conversației.';box.appendChild(note);
 chat.appendChild(box);keepChatPinned();
}
function actionCard(action,token){const box=document.createElement('div');box.className='action';const title=document.createElement('strong');title.textContent='⚠️ Confirmare necesară';box.appendChild(title);const p=document.createElement('p');const names={server_start:'Pornire server Minecraft',server_stop:'Oprire server Minecraft',server_restart:'Repornire server Minecraft',server_install:'Instalare / schimbare software Minecraft',backup_create:'Creare backup Minecraft',backup_restore:'Restaurare backup Minecraft',mod_install:'Instalare mod sau plugin',addon_delete:'Ștergere mod sau plugin',account_user_create:'Creare utilizator în cont',account_user_delete:'Ștergere utilizator din cont',mailbox_create:'Creare căsuță UMN Mail',mailbox_delete:'Ștergere căsuță UMN Mail',mail_alias_create:'Configurare alias UMN Mail',mail_alias_delete:'Ștergere alias UMN Mail',domain_update:'Configurare domeniu UMN',dashboard_url_update:'Schimbare URL privat Dashboard',update_download:'Descărcare actualizare UMN',update_install:'Instalare actualizare UMN',player_action:'Acțiune asupra unui jucător',file_save:'Modificare fișier Minecraft',send_email:'Trimitere e-mail din UMN Mail'};p.textContent=names[action.name]||'Operațiune pe server';box.appendChild(p);if(action.name==='server_install'){const detail=document.createElement('div');detail.textContent='Minecraft '+action.args.minecraft+' · '+action.args.software+(action.args.loader?' · '+action.args.loader:'');box.appendChild(detail)}else if(action.name==='mod_install'){const detail=document.createElement('div');detail.textContent=(action.args.project_title||action.args.type)+' · '+(action.args.version_number||('release '+action.args.version_id))+' · Minecraft '+(action.args.minecraft_version||'')+' · '+(action.args.loader||'');box.appendChild(detail)}else if(action.name==='addon_delete'){const detail=document.createElement('div');detail.textContent=action.args.kind+' · '+(action.args.filename||action.args.query||'');box.appendChild(detail)}else if(action.name==='account_user_delete'){const detail=document.createElement('div');detail.textContent=action.args.username;box.appendChild(detail)}else if(action.name==='mailbox_create'){const detail=document.createElement('div');detail.textContent=action.args.localpart+'@mail.umn.internal · Parola va fi generată și afișată o singură dată după aprobare.';box.appendChild(detail)}else if(action.name==='mailbox_delete'){const detail=document.createElement('div');detail.textContent='Confirmare: '+action.args.confirmation+' · Ștergerea căsuței poate dezactiva automat 2FA.';box.appendChild(detail)}else if(action.name==='mail_alias_create'){const detail=document.createElement('div');detail.textContent=action.args.address;box.appendChild(detail)}else if(action.name==='domain_update'){const detail=document.createElement('div');detail.textContent=action.args.label+'.umn.internal';box.appendChild(detail)}else if(action.name==='dashboard_url_update'){const detail=document.createElement('div');detail.textContent=action.args.use_generic?'Folosește URL-ul generic Dashboard':'Etichetă: '+action.args.label;box.appendChild(detail)}else if(action.name==='update_download'){const detail=document.createElement('div');detail.textContent='Versiune UMN '+action.args.version;box.appendChild(detail)}else if(action.name==='backup_restore'){const detail=document.createElement('div');detail.textContent=action.args.name;box.appendChild(detail)}else if(action.name==='account_user_create'){const detail=document.createElement('div');detail.textContent=action.args.username+' · '+action.args.role;box.appendChild(detail)}else if(action.name==='player_action'){const detail=document.createElement('div');detail.textContent=action.args.action+' · '+action.args.name;box.appendChild(detail)}else if(action.name==='file_save'){const detail=document.createElement('pre');detail.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;max-height:260px;overflow:auto;background:#081526;padding:10px;border-radius:8px';detail.textContent=action.args.path+'\n'+String(action.args.content||'');box.appendChild(detail)}else if(action.name==='send_email'){const detail=document.createElement('pre');detail.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;max-height:260px;overflow:auto;background:#081526;padding:10px;border-radius:8px';detail.textContent='Către: '+action.args.to+'\nSubiect: '+action.args.subject+'\n\n'+String(action.args.body||'');box.appendChild(detail)}
const row=document.createElement('div');row.style.cssText='display:flex;gap:8px;margin-top:12px;flex-wrap:wrap';const yes=document.createElement('button');yes.className='allow';yes.textContent='Allow · Execută';const no=document.createElement('button');no.className='deny';no.textContent='Refuză';row.append(yes,no);box.appendChild(row);yes.onclick=async()=>{yes.disabled=no.disabled=true;statusEl.textContent='Execut operațiunea aprobată…';try{const r=await fetch('/api/help/approve',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({token})});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Operațiunea a eșuat');const resultMessage='✅ '+(d.message||'Operațiunea aprobată a fost executată.');bubble(resultMessage,'assistant');history.push({role:'assistant',content:resultMessage});saveChat();if(d.one_time_secret)oneTimeSecretCard(d.secret_label,d.one_time_secret);statusEl.textContent='Gata!';}catch(e){bubble('Nu am putut executa operațiunea: '+e.message,'assistant');statusEl.textContent='';}box.remove()};no.onclick=async()=>{yes.disabled=no.disabled=true;try{await fetch('/api/help/deny',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({token})})}catch(e){}box.remove();statusEl.textContent='Operațiunea a fost refuzată.'};chat.appendChild(box);chat.scrollTop=chat.scrollHeight}
function newChat(){chatId=makeChatId();chatTitle='Conversație nouă';history=[];turns=0;contextRefreshPending=true;chat.replaceChildren();bubble('Salut! 😊 Sunt asistentul UMN. Cu ce te pot ajuta?','assistant');document.getElementById('savedChats').value='';statusEl.textContent='Chat nou';}
async function saveChat(){if(!chatId)chatId=crypto.randomUUID().replace(/-/g,'');try{await fetch('/api/help/chats/'+chatId,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({title:chatTitle,messages:history})});}catch(e){}}
async function loadChats(){try{const r=await fetch('/api/help/chats');const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Istoricul nu este disponibil');const s=document.getElementById('savedChats');s.replaceChildren(new Option('Conversații salvate…',''));for(const x of d.chats||[])s.add(new Option(x.title+' · '+(x.message_count||0),x.id));}catch(e){statusEl.textContent='Istoricul nu s-a putut încărca: '+e.message}}
async function openChat(id){if(!id)return;try{const r=await fetch('/api/help/chats/'+id);const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Conversația nu a putut fi deschisă');chatId=id;chatTitle=d.chat.title||'Conversație';history=d.chat.messages||[];turns=history.filter(x=>x.role==='user').length;contextRefreshPending=true;chat.replaceChildren();for(const m of history)bubble(m.content,m.role==='user'?'user':'assistant');statusEl.textContent='Conversație redeschisă';}catch(e){statusEl.textContent=e.message}}
async function deleteChat(){if(!chatId){statusEl.textContent='Nu este selectată o conversație.';return}if(!confirm('Ștergi definitiv această conversație salvată?'))return;try{const r=await fetch('/api/help/chats/'+chatId,{method:'DELETE',headers:{'X-CSRF-Token':csrf}});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Ștergerea a eșuat');newChat();await loadChats();statusEl.textContent='Conversație ștearsă.'}catch(e){statusEl.textContent=e.message}}
function partialReply(raw){const m=raw.match(/"reply"\s*:\s*"/);if(!m)return '';let i=m.index+m[0].length,out='',esc=false;for(;i<raw.length;i++){const ch=raw[i];if(esc){out+=ch;esc=false;continue}if(ch==='\\'){out+=ch;esc=true;continue}if(ch==='"')break;out+=ch}try{return JSON.parse('"'+out+'"')}catch(e){return out.replace(/\\n/g,'\n').replace(/\\"/g,'"').replace(/\\\\/g,'\\')}}
function makeChatId(){return (window.crypto&&crypto.randomUUID)?crypto.randomUUID().replace(/-/g,''):('chat'+Date.now().toString(36)+Math.random().toString(36).slice(2,18))}
async function sendMessage(){
 const text=promptEl.value.trim();
 if(!text||send.disabled)return;
 if(aiMode.value==='cloud'&&!providerSlot.value){statusEl.textContent='Nu există nicio cheie cloud configurată în Admin.';return;}
 if(aiMode.value==='local'&&!localAiAvailable){statusEl.textContent='llama.cpp local nu este disponibil pe Admin.';return;}
 const id=chatId||makeChatId();chatId=id;
 if(turns===0)chatTitle=text.slice(0,72);
 promptEl.value='';bubble(text,'user');history.push({role:'user',content:text});
 send.disabled=true;statusEl.textContent='Mesaj trimis. Pregătesc motorul AI…';
 const live=bubble('','assistant');live.classList.add('live');
 live.innerHTML='<div class="live-answer"></div><div class="live-meter"><div class="live-meter-head"><strong class="live-stage">Conectez motorul AI…</strong><strong class="live-percent">0%</strong></div><div class="live-track"><i></i></div><div class="live-stats">Aștept progresul real de la motor…</div></div><div class="typing-dots" aria-label="AI-ul procesează"><i></i><i></i><i></i></div>';
 const answerEl=live.querySelector('.live-answer'),stageEl=live.querySelector('.live-stage'),percentEl=live.querySelector('.live-percent'),barEl=live.querySelector('.live-track i'),statsEl=live.querySelector('.live-stats');
 let raw='',finalData=null,streamError=null;
 const liveStats={total:0,cache:0,processed:0,promptRate:0,generationRate:0,generationTokens:0,elapsed:0,ttft:null};
 function paintProgress(){
  const hasPromptProgress=liveStats.total>0;
  const pct=hasPromptProgress?Math.max(0,Math.min(100,Math.round((liveStats.cache+liveStats.processed)/liveStats.total*100))):0;
  percentEl.textContent=pct+'%';barEl.style.width=pct+'%';
  barEl.parentElement.classList.toggle('indeterminate',!hasPromptProgress);
  const promptText=hasPromptProgress
   ?'Prompt: '+pct+'% · '+fmt(liveStats.cache)+' tokenuri reutilizate din cache · '+fmt(liveStats.processed)+' procesate / '+fmt(liveStats.total)
   :'Prompt: GPU lucrează · progresul tokenurilor nu este încă disponibil de la worker';
  const speedText=liveStats.promptRate?' · procesare prompt '+liveStats.promptRate.toFixed(1)+' tok/s':'';
  const genText=liveStats.generationRate?' · generare '+liveStats.generationRate.toFixed(1)+' tok/s'+(liveStats.generationTokens?' ('+fmt(liveStats.generationTokens)+' tokenuri estimate)':''):'';
  statsEl.textContent=promptText+speedText+genText;
 }
 function handleEvent(name,data){
  if(name==='status'){stageEl.textContent=data.message||'Pregătesc inferența…';if(data.stage==='cache_hit'){liveStats.total=0;percentEl.textContent='100%';barEl.style.width='100%';statsEl.textContent='Cache răspuns: HIT · răspuns complet recuperat fără inferență.';}return;}
  if(name==='progress'){
   liveStats.total=Number(data.total||0);liveStats.cache=Number(data.cache||0);liveStats.processed=Number(data.processed||0);
   const ms=Number(data.time_ms||0);if(ms>0&&liveStats.processed>0)liveStats.promptRate=liveStats.processed/(ms/1000);
   stageEl.textContent='Procesez promptul · KV cache / prefix';paintProgress();return;
  }
  if(name==='heartbeat'){
   if(!liveStats.total)stageEl.textContent='GPU execută inferența… '+Number(data.elapsed_seconds||0).toFixed(0)+' sec';
   paintProgress();return;
  }
  if(name==='metrics'){
   const t=data.llama_timings||{};
   if(Number(t.prompt_per_second)>0)liveStats.promptRate=Number(t.prompt_per_second);
   if(Number(t.predicted_per_second)>0)liveStats.generationRate=Number(t.predicted_per_second);
   if(Number(data.generation_tokens_estimate)>0)liveStats.generationTokens=Number(data.generation_tokens_estimate);
   if(Number(data.generation_elapsed_seconds)>0)liveStats.elapsed=Number(data.generation_elapsed_seconds);
   if(Number(data.generation_tokens_per_second_estimate)>0)liveStats.generationRate=Number(data.generation_tokens_per_second_estimate);
   if(data.llama_timings)stageEl.textContent='Generez răspunsul · măsurători llama.cpp';
   else stageEl.textContent='Generez răspunsul · estimare live';
   paintProgress();return;
  }
  if(name==='delta'){
   raw+=String(data.text||'');const partial=partialReply(raw);if(partial)answerEl.textContent=partial;return;
  }
  if(name==='done'){finalData=data;return;}
  if(name==='error'){streamError=new Error(data.error||'Motorul AI a raportat o eroare.');return;}
 }
 try{
  const includeContext=(contextRefreshPending||turns===0||turns%30===0);
  const r=await fetch('/api/help/chat/stream',{
   method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},
   body:JSON.stringify({messages:history.slice(-15),include_context:includeContext,chat_id:chatId,
    mode:aiMode.value,provider_slot:aiMode.value==='cloud'?Number(providerSlot.value||0):0,
    local_model:aiMode.value==='local'?localModel.value:'',
    compute_target:aiMode.value==='local'?computeTarget.value:'auto',
    compute_device_id:aiMode.value==='local'&&computeTarget.value==='gpu'?computeDevice.value:''})
  });
  if(!r.ok){
   let data={};try{data=await r.json()}catch(e){}
   throw Error(data.error||'Serviciul AI nu este disponibil (HTTP '+r.status+')');
  }
  if(!r.body||!r.body.getReader)throw Error('Browserul nu suportă fluxul de progres AI.');
  const reader=r.body.getReader(),decoder=new TextDecoder();let buffer='';
  const parseBlock=block=>{
   let eventName='message';const dataLines=[];
   for(const line of block.split(/\r?\n/)){
    if(line.startsWith('event:'))eventName=line.slice(6).trim();
    else if(line.startsWith('data:'))dataLines.push(line.slice(5).trim());
   }
   if(!dataLines.length)return;
   let payload={};try{payload=JSON.parse(dataLines.join('\n'))}catch(e){return;}
   handleEvent(eventName,payload);
  };
  while(true){
   const part=await reader.read();
   if(part.done)break;
   buffer+=decoder.decode(part.value,{stream:true});
   let cut;
   while((cut=buffer.indexOf('\n\n'))>=0){
    const block=buffer.slice(0,cut);buffer=buffer.slice(cut+2);parseBlock(block);
    if(streamError)throw streamError;
   }
  }
  buffer+=decoder.decode();if(buffer.trim())parseBlock(buffer);
  if(streamError)throw streamError;
  if(!finalData||finalData.ok!==true)throw Error('Fluxul AI s-a închis fără un eveniment final valid.');
  if(finalData.usage)renderAiUsage(finalData.usage);
  const reply=String(finalData.reply||'').trim() || (finalData.action
   ?'Am pregătit operațiunea solicitată. Verifică detaliile și aprobă explicit numai dacă sunt corecte.'
   :'');
  if(!reply)throw Error('Motorul AI a încheiat fără text, acțiune sau rezultat utilizabil.');
  const diag=finalData.diagnostics||{},tim=diag.llama_timings||{},cm=finalData.cache_metrics||{};
  if(Number(tim.prompt_per_second)>0)liveStats.promptRate=Number(tim.prompt_per_second);
  if(Number(tim.predicted_per_second)>0)liveStats.generationRate=Number(tim.predicted_per_second);
  if(diag.first_token_seconds!==undefined)liveStats.ttft=Number(diag.first_token_seconds);
  answerEl.textContent=reply;live.classList.remove('live');
  const typing=live.querySelector('.typing-dots');if(typing)typing.remove();
  stageEl.textContent='Răspuns finalizat';percentEl.textContent='100%';barEl.style.width='100%';
  const cacheInfo=finalData.cached
   ?(finalData.cache_type==='normalized_response'?'Cache inteligent normalizat HIT · aproximativ ':'Cache răspuns HIT · aproximativ ')+fmt(cm.full_response_cached_tokens||0)+' tokenuri recuperate'
   :'Cache răspuns MISS · KV/prefix: '+fmt(cm.kv_cached_tokens||0)+' tokenuri reutilizate din '+fmt(cm.prompt_tokens||0)
    +' · Context: '+(cm.context_cache_hit?'HIT':'MISS')
    +' · Memorie persistentă: '+fmt(cm.persistent_memory_records_used||0)+' înregistrări';
  const perf=(diag.first_token_seconds!==undefined?' · TTFT '+Number(diag.first_token_seconds).toFixed(2)+'s':'')
   +(liveStats.promptRate?' · prompt '+liveStats.promptRate.toFixed(1)+' tok/s':'')
   +(liveStats.generationRate?' · generare '+liveStats.generationRate.toFixed(1)+' tok/s':'');
  statusEl.textContent='Răspuns primit · '+cacheInfo+perf;
  await loadAiUsage();
  history.push({role:'assistant',content:reply});turns++;contextRefreshPending=false;
  if(finalData.action){
   if(finalData.action_mode==='inspect'){
    const ir=await fetch('/api/help/inspect',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({action:finalData.action})});
    const idata=await ir.json();
    if(ir.ok&&idata.ok){inspectCard(finalData.action,idata.result);history.push({role:'assistant',content:'[Rezultat verificare UMN · '+finalData.action.name+'] '+JSON.stringify(idata.result||{}).slice(0,1800)});}
    else bubble('Verificarea nu a putut fi executată: '+(idata.error||'eroare necunoscută'),'assistant');
   }else{
    const pr=await fetch('/api/help/prepare',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({action:finalData.action})});
    const pd=await pr.json();
    if(pr.ok&&pd.ok&&pd.approval_token)actionCard(pd.action||finalData.action,pd.approval_token);
    else bubble(pd.error||'Acțiunea nu a putut fi pregătită pentru aprobare.','assistant');
   }
  }
  const saved=await fetch('/api/help/chats/'+chatId,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify({title:chatTitle,messages:history})});
  if(!saved.ok)statusEl.textContent+=' · Istoricul nu s-a putut salva';
  else await loadChats();
 }catch(e){
  live.classList.remove('live');const typing=live.querySelector('.typing-dots');if(typing)typing.remove();
  answerEl.textContent='Nu am putut obține răspunsul: '+(e&&e.message?e.message:String(e));
  if(String(e&&e.message||'').includes('Premium')){answerEl.style.color='#ff9b9b';answerEl.style.border='1px solid #d64545';answerEl.style.background='#3b1118';}
  stageEl.textContent='Procesarea a eșuat';statusEl.textContent='Trimiterea a eșuat. Poți încerca din nou.';
  await loadAiUsage();
 }finally{send.disabled=false;promptEl.focus();}
}
send.addEventListener('click',sendMessage);
window.addEventListener('error',e=>{statusEl.textContent='Eroare JavaScript: '+(e.message||'eroare necunoscută')});
loadChats();newChat();loadAiOptions();loadAiUsage();
setInterval(()=>loadAiOptions(),10000);
promptEl.addEventListener('keydown',e=>{if(e.key==='Enter'&&!e.shiftKey){e.preventDefault();sendMessage()}})
</script></body></html>"""

_MAX_STUDIO_PAGE = r'''<!doctype html><html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN MAX Studio</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b1020;color:#eef3ff;font:15px system-ui}main{max-width:1000px;margin:auto;padding:18px}
.panel{background:#17243a;border:1px solid #344968;border-radius:16px;padding:16px;margin:12px 0}nav{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}
button,select,input,textarea{font:inherit;border-radius:10px;padding:10px;border:1px solid #405474;background:#0d192d;color:#fff}button{background:#587dff;border:0;font-weight:700;cursor:pointer}
textarea,input,select{width:100%;margin:6px 0 12px}.tab[aria-selected=true]{background:#1b9a85}.view[hidden]{display:none}.muted{color:#a7b9d5}
#messages{min-height:40vh;max-height:55vh;overflow:auto}.bubble{white-space:pre-wrap;overflow-wrap:anywhere;max-width:86%;padding:12px;border-radius:14px;margin:8px 0;background:#1a2c44}.user{margin-left:auto;background:#24395a}.typing-dots{animation:maxPulse 1s infinite}@keyframes maxPulse{50%{opacity:.25}}
.entry{padding:10px;border-bottom:1px solid #344968;display:flex;gap:10px;align-items:center;justify-content:space-between;flex-wrap:wrap}#notice{white-space:pre-wrap;min-height:22px;color:#a7e8d5}.chat-compose{display:flex;gap:8px;align-items:flex-end}.chat-compose textarea{flex:1;min-width:0;margin:6px 0}.tool-plus{width:44px;height:44px;font-size:24px;padding:0;background:#24395a;border:1px solid #547195}.tool-menu{margin:8px 0;padding:12px;border:1px solid #405474;border-radius:12px;background:#0d192d}.tool-item{display:flex;gap:10px;align-items:flex-start;padding:8px;border-bottom:1px solid #263c58}.tool-item input{width:auto;margin:3px 0}.tool-item small{display:block;color:#a7b9d5}.tool-chips{display:flex;gap:6px;flex-wrap:wrap;margin:8px 0}.tool-chip{font-size:12px;padding:5px 8px;border-radius:999px;background:#213b59;border:1px solid #456384}.tool-approval{border:1px solid #b68b36;background:#2d2514;padding:12px;border-radius:12px;margin:10px 0}.tool-result{border:1px solid #3b6386;background:#10283a;padding:10px;border-radius:12px;margin:8px 0}.tool-actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
</style></head><body><main><h1>✨ UMN MAX Studio</h1><p class="muted">Priority Engine · Memory Vault criptat · Automation Core · Secret Chat Mode</p>
<nav><button class="tab" data-tab="chat" aria-selected="true">Secret Chat</button><button class="tab" data-tab="vault" aria-selected="false">Memory Vault</button><button class="tab" data-tab="automation" aria-selected="false">Automation Core</button></nav>
<div id="notice">Se verifică drepturile UMN MAX…</div>
<section class="view panel" id="view-chat"><label>Model local<select id="chatModel"><option value="qwen3:4b">Qwen3-4B</option><option value="gemma4:e2b">Gemma 4 E2B</option><option value="qwen35:4b">Qwen3.5-4B · Vision</option></select></label>
<label>Execuție locală<select id="secretComputeTarget"><option value="auto">Automat</option><option value="cpu">CPU</option><option value="gpu">GPU</option></select></label>
<label id="secretComputeDeviceWrap" hidden>Dispozitiv GPU<select id="secretComputeDevice" disabled><option value="">Niciun GPU de inferență online</option></select></label>
<p class="muted">Chat general, fără instrucțiunile speciale ale asistentului UMN.</p><div id="messages"></div><div class="tool-menu" id="toolMenu" hidden><strong>Use Tool · Alege instrumentele disponibile</strong><input id="toolFilter" placeholder="Caută în catalogul UMN…"><div id="toolList"></div></div><div class="tool-chips" id="selectedToolChips"></div><div class="chat-compose"><button class="tool-plus" id="toolPlus" type="button" disabled aria-label="Deschide instrumentele" title="Verific suportul modelului…">+</button><textarea id="chatPrompt" rows="3" placeholder="Scrie orice vrei să discuți…"></textarea><button id="chatSend">Trimite</button></div></section>
<section class="view panel" id="view-vault" hidden><h2>Memory Vault</h2><p class="muted">Memoriile sunt criptate AES-GCM și separate per cont UMN.</p><label>Etichetă<input id="vaultLabel" maxlength="100"></label><label>Conținut<textarea id="vaultContent" rows="4" maxlength="20000"></textarea></label><button id="vaultSave">Salvează memoria criptată</button><div id="vaultEntries"></div></section>
<section class="view panel" id="view-automation" hidden><h2>Automation Core</h2><p class="muted">Pași textuali executați în fundal, cu checkpoint și reluare. Nu efectuează acțiuni externe.</p><label>Titlu<input id="taskTitle" maxlength="100" value="Automatizare MAX"></label><label>Model<select id="taskModel"><option value="qwen3:4b">Qwen3-4B</option><option value="gemma4:e2b">Gemma 4 E2B</option></select></label><label>Pași (unul pe linie)<textarea id="taskSteps" rows="5"></textarea></label><button id="taskCreate">Pornește automatizarea</button><div id="taskEntries"></div></section>
</main><script>
const csrf={{ csrf|tojson }},notice=document.getElementById('notice');
async function api(path,method='GET',body){const r=await fetch('/api/help/max/'+path,{method,headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:body===undefined?undefined:JSON.stringify(body),cache:'no-store'});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Operațiunea MAX a eșuat');return d}
async function loadSecretComputeOptions(){
 const target=document.getElementById('secretComputeTarget'),device=document.getElementById('secretComputeDevice'),wrap=document.getElementById('secretComputeDeviceWrap');
 const response=await fetch('/api/help/ai/options',{cache:'no-store'}),data=await response.json();
 if(!response.ok||!data.ok)throw Error(data.error||'Inventarul GPU nu este disponibil.');
 const devices=Array.isArray(data.compute_devices)?data.compute_devices:[];
 const modelSelect=document.getElementById('chatModel'),gpu=[...target.options].find(x=>x.value==='gpu');
 const previousDevice=String(device.value||'');
 const refreshDevices=()=>{
  const selectedModel=String(modelSelect.value||'');
  const compatible=devices.filter(item=>{
   const models=Array.isArray(item.models)?item.models:[item.model];
   return models.includes(selectedModel)||(!models.filter(Boolean).length&&item.source==='dashbird-colab');
  });
  device.replaceChildren();
  for(const item of compatible){
   const models=Array.isArray(item.models)?item.models:[item.model];
   const ready=item.online!==false&&item.inference_ready!==false&&models.includes(selectedModel);
   const state=item.online===false?' · OFFLINE':(item.inference_ready===false?' · VERIFYING AI':'');
   const option=new Option((item.label||item.id)+' · '+item.backend+state,item.id);
   option.disabled=!ready;device.add(option);
  }
  const readyDevices=compatible.filter(item=>{
   const models=Array.isArray(item.models)?item.models:[item.model];
   return item.online!==false&&item.inference_ready!==false&&models.includes(selectedModel);
  });
  if(readyDevices.some(item=>String(item.id)===previousDevice))device.value=previousDevice;
  else if(readyDevices.length)device.value=String(readyDevices[0].id);
  if(!compatible.length)device.add(new Option('Niciun GPU raportat pentru modelul selectat',''));
  device.disabled=!readyDevices.length;
  if(gpu)gpu.disabled=!readyDevices.length;
  if(!readyDevices.length&&target.value==='gpu'){target.value='auto';target.dispatchEvent(new Event('change'));}
 };
 modelSelect.onchange=refreshDevices;
 refreshDevices();
 target.onchange=()=>{wrap.hidden=target.value!=='gpu';};
 target.dispatchEvent(new Event('change'));
 return {target,device};
}
function tab(name){document.querySelectorAll('.tab').forEach(b=>b.setAttribute('aria-selected',String(b.dataset.tab===name)));document.querySelectorAll('.view').forEach(v=>v.hidden=v.id!=='view-'+name)}
document.querySelectorAll('.tab').forEach(b=>b.addEventListener('click',()=>tab(b.dataset.tab)));
const messages=[],box=document.getElementById('messages'),selectedTools=new Set();let toolCatalog=[],toolSupport={};
function bubble(role,text){const n=document.createElement('div');n.className='bubble '+role;n.textContent=text;box.append(n);box.scrollTop=box.scrollHeight;return n}
function compactMessages(){while(messages.length>12){const nextUser=messages.findIndex((item,index)=>index>0&&item.role==='user');if(nextUser<0){messages.splice(0,messages.length-12);break}messages.splice(0,nextUser)}}
function renderSelectedTools(){const host=document.getElementById('selectedToolChips');host.replaceChildren();for(const name of selectedTools){const item=toolCatalog.find(x=>x.name===name);if(!item)continue;const chip=document.createElement('span');chip.className='tool-chip';chip.textContent=item.name+(item.requires_confirmation?' · confirmare':'');host.append(chip)}}
function renderToolList(filter=''){const host=document.getElementById('toolList');host.replaceChildren();const q=filter.toLocaleLowerCase();for(const item of toolCatalog){if(q&&!((item.name+' '+item.description).toLocaleLowerCase().includes(q)))continue;const row=document.createElement('label');row.className='tool-item';const check=document.createElement('input');check.type='checkbox';check.checked=selectedTools.has(item.name);check.onchange=()=>{if(check.checked){if(selectedTools.size>=6){check.checked=false;notice.textContent='Poți activa maximum 6 instrumente simultan.';return}selectedTools.add(item.name)}else selectedTools.delete(item.name);renderSelectedTools()};const text=document.createElement('span');const title=document.createElement('strong');title.textContent=item.name;const desc=document.createElement('small');desc.textContent=item.description+(item.requires_confirmation?' · necesită confirmare':' · read-only');text.append(title,desc);row.append(check,text);host.append(row)}}
function updateToolSupport(){const model=document.getElementById('chatModel').value,plus=document.getElementById('toolPlus'),supported=toolSupport[model]===true;plus.disabled=!supported;plus.title=supported?'Use Tool':'Modelul nu are un chat template verificat pentru tool calling';if(!supported){document.getElementById('toolMenu').hidden=true;if(selectedTools.size){selectedTools.clear();renderSelectedTools();renderToolList()}}if(!supported&&Object.prototype.hasOwnProperty.call(toolSupport,model))notice.textContent='Use Tool nu este disponibil pentru '+model+' pe runnerul activ.';}
async function loadTools(){try{const d=await api('secret-chat/tools');toolCatalog=d.tools||[];toolSupport=d.supported_models||{};renderToolList();updateToolSupport();notice.textContent='MAX activ · '+toolCatalog.length+' instrumente · '+(toolSupport[document.getElementById('chatModel').value]===true?'Use Tool disponibil':'Use Tool indisponibil pentru modelul selectat');}catch(e){toolSupport={};updateToolSupport();notice.textContent='Catalogul de instrumente nu este disponibil: '+e.message}}
document.getElementById('toolPlus').onclick=()=>{if(document.getElementById('toolPlus').disabled)return;const menu=document.getElementById('toolMenu');menu.hidden=!menu.hidden};
document.getElementById('chatModel').onchange=()=>loadTools();
document.getElementById('toolFilter').oninput=e=>renderToolList(e.target.value);
async function helpAction(path,body){const r=await fetch('/api/help/'+path,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(body)});const d=await r.json();if(!r.ok||!d.ok)throw Error(d.error||'Instrumentul UMN a eșuat');return d}
function showToolCard(title,content,kind='tool-result'){const card=document.createElement('div');card.className=kind;const head=document.createElement('strong');head.textContent=title;const pre=document.createElement('pre');pre.style.cssText='white-space:pre-wrap;overflow-wrap:anywhere;max-height:220px;overflow:auto;font:12px ui-monospace,monospace';pre.textContent=typeof content==='string'?content:JSON.stringify(content,null,2);card.append(head,pre);box.append(card);box.scrollTop=box.scrollHeight}
async function confirmToolAction(action,capability){const prepared=await helpAction('prepare',{action});const card=document.createElement('div');card.className='tool-approval';const title=document.createElement('strong');title.textContent='Confirmare necesară · '+capability.name;const detail=document.createElement('p');detail.textContent=capability.description+'\n'+JSON.stringify(action.args||{});const controls=document.createElement('div');controls.className='tool-actions';const allow=document.createElement('button');allow.textContent='Allow · Execută';const deny=document.createElement('button');deny.textContent='Refuză';deny.style.background='#7d3340';controls.append(allow,deny);card.append(title,detail,controls);box.append(card);box.scrollTop=box.scrollHeight;return await new Promise(resolve=>{let settled=false;const finish=value=>{if(settled)return;settled=true;allow.disabled=deny.disabled=true;resolve(value)};allow.onclick=async()=>{try{const result=await helpAction('approve',{token:prepared.approval_token});card.remove();if(result.one_time_secret)showToolCard(result.secret_label||'Secret afișat o singură dată',result.one_time_secret);const safe={...result};delete safe.one_time_secret;finish({approved:true,result:safe})}catch(e){detail.textContent='Operațiunea a eșuat: '+e.message;finish({approved:false,error:e.message})}};deny.onclick=async()=>{try{await helpAction('deny',{token:prepared.approval_token})}catch(e){}card.remove();finish({approved:false,denied:true})}})}
async function executeSecretTool(call){const fn=call.function||{},name=String(fn.name||''),args=fn.arguments||{},cap=toolCatalog.find(x=>x.name===name);if(!cap||!selectedTools.has(name))throw Error('Instrumentul nu a fost selectat sau nu este permis.');const action={name,args};if(cap.requires_confirmation){const decision=await confirmToolAction(action,cap);showToolCard(name,decision);return decision}else{const result=await helpAction('inspect',{action});showToolCard(name,result.result||result);return {ok:true,result:result.result||result}}}
async function requestSecretReply(model){if(selectedTools.size&&!toolSupport[model])throw Error('Modelul selectat nu are suport verificat pentru tool calling.');const target=document.getElementById('secretComputeTarget').value,device=document.getElementById('secretComputeDevice').value;if(target==='gpu'&&!device)throw Error('Selectează un GPU de inferență online.');const compute={compute_target:target,compute_device_id:target==='gpu'?device:''};let data=await api('secret-chat/message','POST',{model,messages,tools:[...selectedTools],...compute});for(let round=0;round<3&&(data.tool_calls||[]).length;round++){const calls=data.tool_calls.slice(0,1);messages.push({role:'assistant',content:data.reply||'',tool_calls:calls});for(const call of calls){let result;try{result=await executeSecretTool(call)}catch(e){result={ok:false,error:e.message};showToolCard('Eroare instrument · '+(call.function||{}).name,e.message)}messages.push({role:'tool',tool_call_id:call.id,content:JSON.stringify(result).slice(0,9000)})}data=await api('secret-chat/message','POST',{model,messages,tools:[...selectedTools],...compute})}return data}
document.getElementById('chatSend').onclick=async()=>{const p=document.getElementById('chatPrompt'),v=p.value.trim(),send=document.getElementById('chatSend');if(!v||send.disabled)return;compactMessages();p.value='';messages.push({role:'user',content:v});bubble('user',v);const wait=bubble('assistant','•••');wait.classList.add('typing-dots');send.disabled=true;try{const model=document.getElementById('chatModel').value,d=await requestSecretReply(model);wait.classList.remove('typing-dots');wait.textContent=d.reply||((d.tool_calls||[]).length?'Instrumentele au fost apelate.':'Răspunsul a fost finalizat.');messages.push({role:'assistant',content:d.reply||''});const timing=d.diagnostics?.llama_timings||{};notice.textContent='Răspuns complet · '+d.provider+(timing.prompt_per_second?' · prefill '+Number(timing.prompt_per_second).toFixed(1)+' tok/s':'')+(timing.predicted_per_second?' · generare '+Number(timing.predicted_per_second).toFixed(1)+' tok/s':'')}catch(e){wait.classList.remove('typing-dots');wait.textContent='Nu am putut genera răspunsul: '+e.message;notice.textContent=e.message}finally{send.disabled=false;p.focus()}};
async function loadVault(){const d=await api('vault'),host=document.getElementById('vaultEntries');host.replaceChildren();for(const e of d.entries){const row=document.createElement('div');row.className='entry';const name=document.createElement('strong');name.textContent=e.label;const open=document.createElement('button');open.textContent='Deschide';open.onclick=async()=>{try{const v=await api('vault/'+e.id);document.getElementById('vaultLabel').value=v.label;document.getElementById('vaultContent').value=v.content}catch(x){notice.textContent=x.message}};const del=document.createElement('button');del.textContent='Șterge';del.onclick=async()=>{try{await api('vault/'+e.id,'DELETE');loadVault()}catch(x){notice.textContent=x.message}};row.append(name,open,del);host.append(row)}}
document.getElementById('vaultSave').onclick=async()=>{try{await api('vault','POST',{label:document.getElementById('vaultLabel').value,content:document.getElementById('vaultContent').value});notice.textContent='Memorie criptată și salvată.';document.getElementById('vaultContent').value='';loadVault()}catch(e){notice.textContent=e.message}};
window.maxTaskIds=[];async function loadTasks(){const host=document.getElementById('taskEntries');host.replaceChildren();try{const list=await api('automation');window.maxTaskIds=list.tasks.map(x=>x.id)}catch(e){notice.textContent=e.message;return}for(const id of window.maxTaskIds){try{const t=(await api('automation/'+id)).task,row=document.createElement('div');row.className='entry';const label=document.createElement('span');label.textContent=t.title+' · '+t.status+' · '+t.current_step+'/'+t.total_steps;row.append(label);if(['paused','failed'].includes(t.status)){const b=document.createElement('button');b.textContent='Reia';b.onclick=async()=>{await api('automation/'+id+'/resume','POST',{});loadTasks()};row.append(b)}if(['queued','running','paused','failed'].includes(t.status)){const b=document.createElement('button');b.textContent='Anulează';b.onclick=async()=>{await api('automation/'+id+'/cancel','POST',{});loadTasks()};row.append(b)}for(const result of t.results||[]){const p=document.createElement('p');p.className='muted';p.textContent=result;row.append(p)}host.append(row)}catch(e){}}}
document.getElementById('taskCreate').onclick=async()=>{try{const steps=document.getElementById('taskSteps').value.split('\n').map(x=>x.trim()).filter(Boolean),d=await api('automation','POST',{title:document.getElementById('taskTitle').value,model:document.getElementById('taskModel').value,steps});window.maxTaskIds.unshift(d.task_id);notice.textContent='Automatizarea a fost pusă în coadă.';loadTasks()}catch(e){notice.textContent=e.message}};
(async()=>{try{const f=await api('features');notice.textContent='MAX activ · '+f.vault_entries+' memorii criptate · '+f.automation_tasks+' automatizări';await loadSecretComputeOptions();await loadVault();await loadTasks();await loadTools();setInterval(()=>loadTasks(),5000);setInterval(()=>loadTools(),30000);setInterval(()=>loadSecretComputeOptions().catch(e=>{notice.textContent='Inventarul GPU nu este disponibil: '+e.message}),10000)}catch(e){notice.textContent='Acces MAX indisponibil: '+e.message}})();
</script></body></html>'''


def _role_allows_action(role, action_name):
    permissions = {
        "Owner": {"server_start","server_stop","server_restart","server_install","backup_create","backup_restore","mod_install","addon_delete","account_user_create","account_user_delete","player_action","server_command","file_save","send_email","domain_update","dashboard_url_update","mailbox_create","mailbox_delete","mail_alias_create","mail_alias_delete","update_download","update_install"},
        "Admin": {"server_start","server_stop","server_restart","server_install","backup_create","mod_install","addon_delete","player_action","server_command","file_save"},
        "Moderator": {"player_action"},
    }
    return action_name in permissions.get(str(role or ""), set())


def register_help_assistant(app, context_provider):
    bp = Blueprint("umn_help_assistant_" + secrets.token_hex(4), __name__)

    def _admin_api_request(method, path, payload=None, params=None, timeout=(2, 15)):
        configured = str(os.environ.get("UMN_ADMIN_API_BASE_URL", "")).strip().rstrip("/")
        admin_ip = str(os.environ.get("UMN_ADMIN_TAILSCALE_IP", "")).strip()
        if re.fullmatch(r"100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.(?:[0-9]{1,3})\.(?:[0-9]{1,3})", admin_ip):
            base = "http://" + admin_ip + ":8787"
        elif configured:
            base = configured
        else:
            base = "http://api.umn.internal:8787"
        response = _ai_http_request(method, base + path, json=payload, params=params,
                                    headers={"Accept": "application/json"}, timeout=timeout)
        try:
            data = response.json()
        except Exception:
            raise RuntimeError("DASHBIRD Admin API a returnat un răspuns invalid (HTTP " + str(response.status_code) + ").")
        if not response.ok or data.get("ok") is not True:
            raise RuntimeError(str(data.get("error") or "DASHBIRD Admin API HTTP " + str(response.status_code)))
        return data

    @bp.get("/help/max-studio")
    def help_max_studio_page():
        if not session.get("username"):
            return redirect("/?next=%2Fhelp%2Fmax-studio")
        from flask import render_template_string
        return render_template_string(_MAX_STUDIO_PAGE, csrf=session.get("csrf", ""))

    # MAX proxy: only allowlisted paths, authenticated UMN session and CSRF-checked writes.
    @bp.route("/api/help/max/<path:subpath>", methods=["GET", "POST", "DELETE"])
    def help_max_proxy(subpath):
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        if request.method in {"POST", "DELETE"} and not secrets.compare_digest(
                str(request.headers.get("X-CSRF-Token", "")), str(session.get("csrf", ""))):
            return jsonify(ok=False, error="CSRF validation failed"), 403
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not re.fullmatch(r"umn-[A-Za-z0-9-]{1,100}", instance_id):
            return jsonify(ok=False, error="Identitatea instanței UMN nu este disponibilă."), 503
        routes = {
            ("features", "GET"): "/api/v1/ai/max/features/" + instance_id,
            ("vault", "GET"): "/api/v1/ai/max/vault/" + instance_id,
            ("vault", "POST"): "/api/v1/ai/max/vault/" + instance_id,
            ("automation", "GET"): "/api/v1/ai/max/automation/" + instance_id,
            ("automation", "POST"): "/api/v1/ai/max/automation/" + instance_id,
            ("secret-chat/message", "POST"): "/api/v1/ai/max/secret-chat/" + instance_id + "/message",
            ("secret-chat/tools", "GET"): "/api/v1/ai/max/secret-chat/" + instance_id + "/tools",
        }
        match = re.fullmatch(r"vault/([A-Za-z0-9_-]{12,80})", subpath)
        if match and request.method in {"GET", "DELETE"}:
            routes[(subpath, request.method)] = "/api/v1/ai/max/vault/" + instance_id + "/" + match.group(1)
        match = re.fullmatch(r"automation/([A-Za-z0-9_-]{12,80})(?:/(resume|cancel))?", subpath)
        if match and request.method in {"GET", "POST"}:
            suffix = ("/" + match.group(2)) if match.group(2) else ""
            routes[(subpath, request.method)] = "/api/v1/ai/max/automation/" + instance_id + "/" + match.group(1) + suffix
        target = routes.get((subpath, request.method))
        if not target:
            return jsonify(ok=False, error="Rută MAX nepermisă."), 404
        try:
            payload = request.get_json(silent=True) if request.method == "POST" else None
            if subpath == "secret-chat/message" and request.method == "POST":
                if not isinstance(payload, dict):
                    return jsonify(ok=False, error="Cererea Secret Chat este invalidă."), 400
                selected = payload.get("tools") or []
                if (not isinstance(selected, list) or len(selected) > 12
                        or any(not isinstance(item, str) for item in selected)
                        or len(set(selected)) != len(selected)):
                    return jsonify(ok=False, error="Selectează maximum 6 instrumente distincte."), 400
                role = str((context_provider() or {}).get("account", {}).get("role") or "")
                if not isinstance(payload, dict):
                    payload = {}
                allow_colab_gpu = role == "Owner"
                payload["allow_colab_gpu"] = allow_colab_gpu
                compute_target = str(payload.get("compute_target") or "auto").lower()
                compute_device_id = str(payload.get("compute_device_id") or "")
                if compute_target == "gpu" and compute_device_id.startswith("gpu-") and not allow_colab_gpu:
                    return jsonify(ok=False, error="GPU-urile Colab DASHBIRD sunt rezervate rolului Owner."), 403
                for tool_name in selected:
                    capability = _capability(str(tool_name))
                    if not capability or role not in capability.get("roles", []):
                        return jsonify(ok=False, error="Instrumentul solicitat nu este disponibil pentru rolul contului."), 403
                    if capability.get("confirmation") is True and not _role_allows_action(role, str(tool_name)):
                        return jsonify(ok=False, error="Rolul contului nu poate aproba acest instrument."), 403
                    if capability.get("confirmation") is False and capability.get("method") != "GET":
                        return jsonify(ok=False, error="Instrumentul read-only are o definiție invalidă."), 403
            data = _admin_api_request(request.method, target, payload=payload, timeout=(3, 250))
            if subpath == "secret-chat/tools" and request.method == "GET":
                role = str((context_provider() or {}).get("account", {}).get("role") or "")
                data["tools"] = [item for item in data.get("tools", [])
                                 if isinstance(item, dict) and role in item.get("roles", [])]
            return jsonify(data)
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)[:500]), 502

    def _sync_local_premium_subscription(owner):
        owner = str(owner or "").strip()
        if owner == "owner":
            owner = str(os.environ.get("UMN_ACCOUNT_LOGIN") or owner).strip()
        if not owner:
            return False
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not re.fullmatch(r"umn-[A-Za-z0-9-]{1,100}", instance_id):
            raise RuntimeError("Identitatea instanței UMN nu este disponibilă pentru sincronizarea Premium.")
        bank_root = Path(os.environ.get("UMN_BANK_DATA", "server-data/umn-bank"))
        bank_path = bank_root / "bank.sqlite3"
        if not bank_path.is_file():
            return False
        connection = sqlite3.connect(str(bank_path), timeout=3)
        connection.row_factory = sqlite3.Row
        try:
            table = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='subscriptions'"
            ).fetchone()
            if not table:
                return False
            row = connection.execute(
                """SELECT subscription_id,plan,card_id,status,amount_minor,started_at,period_start,
                   period_end,next_charge_at,carry_tokens,carry_messages,carry_processing,
                   allowance_tokens,allowance_messages,allowance_processing,last_charge_reference,
                   quota_reset_at,created_at,updated_at
                   FROM subscriptions WHERE owner=? AND status IN ('ACTIVE','PAST_DUE','CANCELLED')
                   ORDER BY created_at DESC LIMIT 1""",
                (owner,),
            ).fetchone()
            if not row:
                return False
            snapshot = dict(row)
        finally:
            connection.close()
        _admin_api_request(
            "POST", "/api/v1/finance/" + instance_id + "/subscription/sync-website",
            payload={"owner": owner, "subscription": snapshot}, timeout=(2, 10),
        )
        return True

    capability_cache = {"expires": 0.0, "manifest": None}

    def _capability_manifest():
        now = time.time()
        cached = capability_cache.get("manifest")
        if isinstance(cached, dict) and now < float(capability_cache.get("expires") or 0):
            return cached
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not instance_id:
            raise RuntimeError("Identitatea instanței UMN lipsește pentru registrul de capabilități.")
        data = _admin_api_request("GET", "/api/v1/ai/capabilities/" + instance_id, timeout=(2, 10))
        manifest = data.get("capabilities")
        if not isinstance(manifest, dict) or manifest.get("schema_version") != 1:
            raise RuntimeError("Registrul de capabilități UMN are o versiune invalidă.")
        if not isinstance(manifest.get("read_actions"), list) or not isinstance(manifest.get("write_actions"), list):
            raise RuntimeError("Registrul de capabilități UMN este incomplet.")
        capability_cache.update({"expires": now + 60.0, "manifest": manifest})
        return manifest

    def _capability(name, write=None):
        manifest = _capability_manifest()
        groups = []
        if write is not True:
            groups.extend(manifest.get("read_actions", []))
        if write is not False:
            groups.extend(manifest.get("write_actions", []))
        return next((item for item in groups if isinstance(item, dict) and item.get("name") == name), None)

    def _local_get(path, query=None):
        serializer=app.session_interface.get_signing_serializer(app)
        cookie=serializer.dumps(dict(session))
        with app.test_client() as client:
            client.set_cookie(app.config.get("SESSION_COOKIE_NAME","session"),cookie)
            response=client.get(path,query_string=query or {})
            data=response.get_json(silent=True) or {}
            if response.status_code>=400:
                raise RuntimeError(str(data.get("error") or "Nu am putut verifica datele Modrinth."))
            return data
    @bp.get("/api/help/dashboard-url")
    def help_dashboard_url():
        if not session.get("username"):
            return jsonify(ok=False,error="Login required"),401
        context=context_provider() or {}
        target=str(context.get("dashboard_url") or "").strip()
        if target and "://" not in target:
            target="https://"+target
        parsed=urlparse(target)
        if parsed.scheme!="https" or not parsed.hostname or parsed.username or parsed.password:
            return jsonify(ok=False,error="Adresa Dashboard Owner nu este configurată."),503
        return jsonify(ok=True,dashboard_url=target)

    @bp.get("/help")
    def help_page():
        if not session.get("username"):
            return redirect("/?next=%2Fhelp")
        from flask import render_template_string
        return render_template_string(_PAGE, csrf=session.get("csrf", ""))


    def _admin_chat_request(method, path, payload=None):
        instance_id=str(os.environ.get("UMN_INSTANCE_ID","")).strip()
        admin_ip=str(os.environ.get("UMN_ADMIN_TAILSCALE_IP","")).strip()
        if not instance_id or not admin_ip: raise RuntimeError("Identitatea privată a instanței UMN nu este disponibilă.")
        address=ipaddress.ip_address(admin_ip)
        if address not in ipaddress.ip_network("100.64.0.0/10"): raise RuntimeError("Adresa privată Admin nu este validă.")
        ca=Path("runtime/umn-root-ca.crt"); verify=str(ca) if ca.is_file() else True
        url="http://"+str(address)+":8787/api/v1/ai/chats/"+instance_id+path
        response=_ai_http_request(method,url,json=payload,timeout=(2,20))
        data=response.json()
        if not response.ok or data.get("ok") is not True: raise RuntimeError(data.get("error") or "Admin chat storage error")
        return data

    @bp.get("/api/help/ai/options")
    def help_ai_options():
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not instance_id:
            return jsonify(ok=False, error="Identitatea instanței UMN nu este disponibilă."), 503
        try:
            data = _admin_api_request("GET", "/api/ai/providers",
                                      params={"instance_id": instance_id}, timeout=(5, 10))
            role = str((context_provider() or {}).get("account", {}).get("role") or "")
            local_models = [dict(item) for item in data.get("local_models", []) if isinstance(item, dict)]
            compute_devices = [dict(item) for item in data.get("compute_devices", []) if isinstance(item, dict)]
            worker_count = int(data.get("distributed_worker_count") or 0)
            gpu_worker_count = int(data.get("distributed_worker_gpu_count") or 0)
            if role != "Owner":
                colab_online = sum(1 for item in compute_devices
                                   if item.get("source") == "dashbird-colab" and item.get("online") is True)
                compute_devices = [item for item in compute_devices if item.get("source") != "dashbird-colab"]
                worker_count = max(0, worker_count - colab_online)
                gpu_worker_count = max(0, gpu_worker_count - colab_online)
                for item in local_models:
                    colab_count = int(item.get("colab_worker_count") or 0)
                    item["worker_count"] = max(0, int(item.get("worker_count") or 0) - colab_count)
                    item["available"] = bool(item.get("admin_available") or item["worker_count"])
            local_available = any(item.get("available") for item in local_models)
            return jsonify(ok=True, providers=data.get("providers", []),
                           local_available=local_available,
                           local_model=str(data.get("local_model") or "qwen3:4b"),
                           local_models=local_models,
                           compute_devices=compute_devices,
                           distributed_worker_count=worker_count,
                           distributed_worker_gpu_count=gpu_worker_count,
                           distributed_worker_cpu_budget_percent=int(data.get("distributed_worker_cpu_budget_percent") or 90),
                           distributed_worker_cpu_budget_policy=str(data.get("distributed_worker_cpu_budget_policy") or "80% busy / 90% idle"))
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)[:400]), 502

    @bp.post("/api/help/ai/billing/open")
    def help_ai_billing_open():
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        if not secrets.compare_digest(str(request.headers.get("X-CSRF-Token", "")),
                                      str(session.get("csrf", ""))):
            return jsonify(ok=False, error="CSRF validation failed"), 403
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not instance_id:
            return jsonify(ok=False, error="Identitatea instanței UMN nu este disponibilă."), 503
        try:
            _sync_local_premium_subscription(session.get("username"))
            data = _admin_api_request("POST", "/api/v1/ai/billing/handoff/" + instance_id,
                                      payload={}, timeout=(2, 15))
            return jsonify(ok=True, url=data.get("url"))
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)[:400]), 502

    @bp.get("/api/help/ai/usage")
    def help_ai_usage():
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        instance_id = str(os.environ.get("UMN_INSTANCE_ID", "")).strip()
        if not instance_id:
            return jsonify(ok=False, error="Identitatea instanței UMN nu este disponibilă."), 503
        try:
            _sync_local_premium_subscription(session.get("username"))
            data = _admin_api_request("GET", "/api/v1/ai/usage/" + instance_id, timeout=(5, 12))
            return jsonify(ok=True, usage=data.get("usage", {}))
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)[:400]), 502

    @bp.get("/api/help/chats")
    def help_chats_list():
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        try: return jsonify(_admin_chat_request("GET",""))
        except Exception as exc: return jsonify(ok=False,error=str(exc)[:400]),502

    @bp.get("/api/help/chats/<chat_id>")
    def help_chats_get(chat_id):
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        try: return jsonify(_admin_chat_request("GET","/"+chat_id))
        except Exception as exc: return jsonify(ok=False,error=str(exc)[:400]),502

    @bp.post("/api/help/chats/<chat_id>")
    def help_chats_save(chat_id):
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        if not secrets.compare_digest(str(request.headers.get("X-CSRF-Token","")),str(session.get("csrf",""))): return jsonify(ok=False,error="CSRF validation failed"),403
        payload=request.get_json(silent=True) or {}
        try: return jsonify(_admin_chat_request("POST","",{"id":chat_id,"title":payload.get("title"),"messages":payload.get("messages")}))
        except Exception as exc: return jsonify(ok=False,error=str(exc)[:400]),502

    @bp.delete("/api/help/chats/<chat_id>")
    def help_chats_delete(chat_id):
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        if not secrets.compare_digest(str(request.headers.get("X-CSRF-Token","")),str(session.get("csrf",""))): return jsonify(ok=False,error="CSRF validation failed"),403
        try: return jsonify(_admin_chat_request("DELETE","/"+chat_id))
        except Exception as exc: return jsonify(ok=False,error=str(exc)[:400]),502

    @bp.post("/api/help/chat/stream")
    def help_chat_stream():
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        account_role = str((context_provider() or {}).get("account", {}).get("role") or "")
        allow_colab_gpu = account_role == "Owner"
        payload=request.get_json(silent=True) or {}; messages=payload.get("messages")
        if not isinstance(messages,list) or not messages or len(messages)>16: return jsonify(ok=False,error="Conversație invalidă."),400
        clean=[]
        for item in messages:
            if not isinstance(item,dict) or item.get("role") not in {"user","assistant"} or not isinstance(item.get("content"),str) or not item["content"].strip() or len(item["content"])>8000:
                return jsonify(ok=False,error="Mesaj invalid."),400
            clean.append({"role":item["role"],"content":item["content"]})
        clean=_compact_ai_messages(clean)
        instance_id=str(os.environ.get("UMN_INSTANCE_ID","")).strip(); admin_ip=str(os.environ.get("UMN_ADMIN_TAILSCALE_IP","")).strip()
        if not instance_id or not admin_ip: return jsonify(ok=False,error="Identitatea privată a instanței UMN nu este disponibilă."),503
        try:
            address=ipaddress.ip_address(admin_ip)
            if address not in ipaddress.ip_network("100.64.0.0/10"): return jsonify(ok=False,error="Adresa privată Admin nu este validă."),503
            context={}
            if payload.get("include_context") is True:
                context=context_provider() or {}
                context={k:v for k,v in context.items() if k not in {"password","token","secret","api_key","cookie"}}
                context=_compact_ai_context(context, clean)
            mode = str(payload.get("mode") or "cloud")
            try:
                provider_slot = int(payload.get("provider_slot") or 0)
            except (TypeError, ValueError):
                return jsonify(ok=False,error="Slotul furnizorului AI este invalid."),400
            local_model = str(payload.get("local_model") or "qwen3:4b") if mode == "local" else ""
            compute_target = str(payload.get("compute_target") or "auto").lower()
            compute_device_id = str(payload.get("compute_device_id") or "")
            if compute_target not in {"auto", "cpu", "gpu"}:
                return jsonify(ok=False,error="Ținta de calcul selectată nu este validă."),400
            if compute_target == "gpu" and (mode != "local" or not compute_device_id):
                return jsonify(ok=False,error="Selectează un GPU de inferență disponibil pentru AI local."),400
            if compute_target == "gpu" and compute_device_id.startswith("gpu-") and not allow_colab_gpu:
                return jsonify(ok=False,error="GPU-urile Colab DASHBIRD sunt rezervate rolului Owner."),403
            if mode not in {"local", "cloud"}:
                return jsonify(ok=False,error="Mod AI invalid."),400
            if mode == "local" and local_model not in {"qwen3:4b", "gemma4:e2b", "qwen35:4b"}:
                return jsonify(ok=False,error="Model AI local invalid."),400
            token_started = time.monotonic()
            token_data = _admin_api_request("POST", "/api/ai/llama/token",
                {"instance_id":instance_id,"mode":mode,"provider_slot":provider_slot,
                 "local_model":local_model,"allow_colab_gpu":allow_colab_gpu}, timeout=(2, 15))
            token_issue_seconds = time.monotonic() - token_started
            stream_started = time.monotonic()
            upstream=_ai_http_request("POST","http://"+str(address)+":8787/api/v1/ai/chat/stream/"+instance_id,
                json={"messages":clean,"context":context,"chat_id":str(payload.get("chat_id") or ""),
                      "mode":mode,"provider_slot":provider_slot,"local_model":local_model,
                      "compute_target":compute_target,"compute_device_id":compute_device_id,
                      "allow_colab_gpu":allow_colab_gpu},
                headers={"Accept":"text/event-stream","Authorization":"Bearer "+str(token_data.get("token") or "")},
                timeout=(2,610),stream=True)
            upstream_headers_seconds = time.monotonic() - stream_started
            if not upstream.ok:
                try:
                    error_payload = upstream.json()
                    detail = error_payload.get("error") or "Admin AI HTTP " + str(upstream.status_code)
                    usage = error_payload.get("usage")
                except Exception:
                    detail = "Admin AI HTTP " + str(upstream.status_code)
                    usage = None
                upstream.close()
                return jsonify(ok=False, error=str(detail), usage=usage), upstream.status_code
        except requests.Timeout: return jsonify(ok=False,error="Admin AI gateway a depășit limita de 10 minute."),504
        except Exception as exc:
            detail=str(exc)[:500]
            if "Qwen3.5-4B necesită" in detail:
                return jsonify(ok=False,error=detail),403
            return jsonify(ok=False,error=detail),502

        def relay():
            first_line_at = None
            event_lines = []

            def emit_block(lines):
                if not lines:
                    return b"\n"
                event_name = "message"
                data_lines = []
                for item in lines:
                    if item.startswith("event:"):
                        event_name = item[6:].strip()
                    elif item.startswith("data:"):
                        data_lines.append(item[5:].strip())
                if event_name == "done" and data_lines:
                    try:
                        data = json.loads("\n".join(data_lines))
                    except Exception:
                        data = None
                    if isinstance(data, dict) and data.get("ok") is True:
                        action = data.get("action")
                        if isinstance(action, dict) and action.get("name") == "mod_install" and isinstance(action.get("args"), dict) and action["args"].get("query"):
                            kind = str(action["args"].get("type") or "mods")
                            query = str(action["args"].get("query") or "")[:120]
                            if kind in {"mods", "plugins"} and len(query) >= 2:
                                search = _local_get("/api/addons/search", {"type": kind, "q": query})
                                hits = search.get("results") or []
                                if not hits:
                                    data["reply"] = str(data.get("reply") or "") + "\nNu am găsit un rezultat Modrinth pentru „" + query + "”. Încearcă un nume mai exact."
                                    action = None
                                else:
                                    selected = hits[0]
                                    project_id = str(selected.get("project_id") or "")
                                    if re.fullmatch(r"[A-Za-z0-9]{6,64}", project_id):
                                        details = _local_get("/api/addons/project/" + project_id)
                                        compatible = details.get("compatible_versions") or []
                                        if compatible:
                                            release = compatible[0]
                                            action = {"name": "mod_install", "args": {
                                                "type": kind, "version_id": str(release.get("id") or ""),
                                                "project_title": str(selected.get("title") or query)[:120],
                                                "version_number": str(release.get("version_number") or release.get("name") or "")[:80],
                                                "minecraft_version": str(details.get("minecraft_version") or "")[:40],
                                                "loader": str(details.get("loader") or "")[:40]}}
                                        else:
                                            data["reply"] = str(data.get("reply") or "") + "\nAm găsit „" + str(selected.get("title") or query) + "”, dar nu există o versiune compatibilă cu Minecraft " + str(details.get("minecraft_version") or "?") + " și loaderul " + str(details.get("loader") or "?") + ". Nu am instalat nimic."
                                            action = None
                        if isinstance(action, dict):
                            action_name = str(action.get("name") or "")
                            capability = _capability(action_name)
                            account_context = (context_provider() or {}).get("account", {})
                            role = str(account_context.get("role") or "")
                            if not capability:
                                data["reply"] = str(data.get("reply") or "") + "\nAceastă operațiune nu există în registrul de capabilități UMN."
                                action = None
                            elif role not in capability.get("roles", []):
                                data["reply"] = str(data.get("reply") or "") + "\nRolul contului tău nu permite această operațiune."
                                action = None
                            elif capability.get("confirmation") is True:
                                if not _role_allows_action(role, action_name):
                                    data["reply"] = str(data.get("reply") or "") + "\nOperațiunea nu este autorizată pentru rolul contului."
                                    action = None
                                else:
                                    token = secrets.token_urlsafe(32)
                                    session["umn_help_pending_action"] = {
                                        "token": token, "action": action, "created": int(time.time()),
                                        "user": session.get("username"),
                                    }
                                    data["approval_token"] = token
                            elif capability.get("method") == "GET":
                                data["action_mode"] = "inspect"
                        data["action"] = action
                        lines = ["event: done", "data: " + json.dumps(data, ensure_ascii=True)]
                return ("\n".join(lines) + "\n\n").encode("utf-8")

            try:
                upstream.encoding="utf-8"
                yield ("event: telemetry\ndata: "+json.dumps({
                    "token_issue_seconds": round(token_issue_seconds,4),
                    "upstream_headers_seconds": round(upstream_headers_seconds,4),
                },ensure_ascii=True)+"\n\n").encode("utf-8")
                for line in upstream.iter_lines(chunk_size=1,decode_unicode=True):
                    if line is None: continue
                    if first_line_at is None:
                        first_line_at = time.monotonic()
                        yield ("event: telemetry\ndata: "+json.dumps({
                            "time_to_first_upstream_line_seconds": round(first_line_at-stream_started,4),
                        },ensure_ascii=True)+"\n\n").encode("utf-8")
                    if line == "":
                        if event_lines:
                            yield emit_block(event_lines)
                            event_lines = []
                    else:
                        event_lines.append(line)
                if event_lines:
                    yield emit_block(event_lines)
            except requests.Timeout:
                yield ("event: error\ndata: "+json.dumps({"error":"Fluxul AI a depășit limita de 10 minute."},ensure_ascii=False)+"\n\n").encode()
            except Exception as exc:
                yield ("event: error\ndata: "+json.dumps({"error":str(exc)[:400]},ensure_ascii=False)+"\n\n").encode()
            finally: upstream.close()
        return Response(stream_with_context(relay()),content_type="text/event-stream; charset=utf-8",
            headers={"Cache-Control":"no-cache, no-transform","X-Accel-Buffering":"no","Connection":"keep-alive",
                     "Content-Encoding":"identity","Vary":"Accept-Encoding"})

    @bp.post("/api/help/chat")
    def help_chat():
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        payload = request.get_json(silent=True) or {}
        messages = payload.get("messages")
        if not isinstance(messages, list) or not messages or len(messages) > 16:
            return jsonify(ok=False, error="Conversație invalidă."), 400
        clean=[]
        for item in messages:
            if not isinstance(item, dict) or item.get("role") not in {"user","assistant"}:
                return jsonify(ok=False,error="Mesaj invalid."),400
            value=item.get("content")
            if not isinstance(value,str) or not value.strip() or len(value)>8000:
                return jsonify(ok=False,error="Mesaj invalid sau prea lung."),400
            clean.append({"role":item["role"],"content":value})
        clean=_compact_ai_messages(clean)
        instance_id=str(os.environ.get("UMN_INSTANCE_ID","")).strip()
        admin_ip=str(os.environ.get("UMN_ADMIN_TAILSCALE_IP","")).strip()
        if not instance_id or not admin_ip:
            return jsonify(ok=False,error="Identitatea privată a instanței UMN nu este disponibilă."),503
        try:
            context={}
            if payload.get("include_context") is True:
                context=context_provider() or {}
                context={k:v for k,v in context.items() if k not in {"password","token","secret","api_key","cookie"}}
                context=_compact_ai_context(context, clean)
            admin_address=ipaddress.ip_address(admin_ip)
            if admin_address not in ipaddress.ip_network("100.64.0.0/10"):
                return jsonify(ok=False,error="Adresa privată Admin nu este validă."),503
            mode=str(payload.get("mode") or "cloud")
            try: provider_slot=int(payload.get("provider_slot") or 0)
            except (TypeError,ValueError): return jsonify(ok=False,error="Slotul furnizorului AI este invalid."),400
            local_model=str(payload.get("local_model") or "qwen3:4b") if mode=="local" else ""
            if mode not in {"local","cloud"}: return jsonify(ok=False,error="Mod AI invalid."),400
            if mode=="local" and local_model not in {"qwen3:4b","gemma4:e2b","qwen35:4b"}:
                return jsonify(ok=False,error="Model AI local invalid."),400
            token_data=_admin_api_request("POST","/api/ai/llama/token",
                {"instance_id":instance_id,"mode":mode,"provider_slot":provider_slot,"local_model":local_model},timeout=(5,15))
            response=_ai_http_request("POST","http://"+str(admin_address)+":8787/api/v1/ai/chat/"+instance_id,
                json={"messages":clean,"context":context,"chat_id":str(payload.get("chat_id") or ""),"mode":mode,"provider_slot":provider_slot,"local_model":local_model},
                headers={"Accept":"application/json","Authorization":"Bearer "+str(token_data.get("token") or "")},
                timeout=(2,185),stream=False)
            try:data=response.json()
            except Exception:raise RuntimeError("Admin AI gateway returned an invalid response (HTTP "+str(response.status_code)+").")
            if not response.ok or data.get("ok") is not True:
                return jsonify(ok=False, error=str(data.get("error") or ("Admin AI gateway HTTP "+str(response.status_code))),
                               usage=data.get("usage")), response.status_code
            action=data.get("action")
            result={"ok":True,"reply":str(data.get("reply") or "")[:6000],"action":None,
                    "cached":bool(data.get("cached")),"cache_type":data.get("cache_type"),
                    "cache_metrics":data.get("cache_metrics") if isinstance(data.get("cache_metrics"),dict) else {},
                    "diagnostics":data.get("diagnostics") if isinstance(data.get("diagnostics"),dict) else {},
                    "provider":str(data.get("provider") or "")[:120]}
            if isinstance(action,dict) and action.get("name")=="mod_install" and isinstance(action.get("args"),dict) and action["args"].get("query"):
                kind=str(action["args"].get("type") or "mods")
                query=str(action["args"].get("query") or "")[:120]
                if kind not in {"mods","plugins"} or len(query)<2:
                    return jsonify(ok=False,error="Căutarea modului/pluginului este invalidă."),400
                search=_local_get("/api/addons/search",{"type":kind,"q":query})
                hits=search.get("results") or []
                if not hits:
                    return jsonify(ok=True,reply="Nu am găsit un rezultat Modrinth pentru „"+query+"”. Încearcă un nume mai exact.",action=None)
                selected_project=hits[0]
                project_id=str(selected_project.get("project_id") or "")
                if not __import__("re").fullmatch(r"[A-Za-z0-9]{6,64}",project_id):
                    return jsonify(ok=False,error="Modrinth a returnat un identificator de proiect invalid."),502
                details=_local_get("/api/addons/project/"+project_id)
                compatible=details.get("compatible_versions") or []
                if not compatible:
                    return jsonify(ok=True,reply="Am găsit „"+str(selected_project.get("title") or query)+"”, dar nu există o versiune compatibilă cu Minecraft "+str(details.get("minecraft_version") or "?")+" și loaderul "+str(details.get("loader") or "?")+". Nu am instalat nimic.",action=None)
                release=compatible[0]
                action={"name":"mod_install","args":{"type":kind,"version_id":str(release.get("id") or ""),"project_title":str(selected_project.get("title") or query)[:120],"version_number":str(release.get("version_number") or release.get("name") or "")[:80],"minecraft_version":str(details.get("minecraft_version") or "")[:40],"loader":str(details.get("loader") or "")[:40]}}
            if isinstance(action, dict):
                action_name = str(action.get("name") or "")
                action_args = action.get("args", {})
                if not isinstance(action_args, dict):
                    action = None
                else:
                    capability = _capability(action_name)
                    account_context = (context_provider() or {}).get("account", {})
                    role = str(account_context.get("role") or "")
                    if not capability:
                        result["reply"] += "\\nAceastă operațiune nu există în registrul de capabilități UMN."
                        action = None
                    elif role not in capability.get("roles", []):
                        result["reply"] += "\\nRolul contului tău nu permite această operațiune."
                        action = None
                    elif capability.get("confirmation") is True:
                        if not _role_allows_action(role, action_name):
                            result["reply"] += "\\nOperațiunea nu este autorizată pentru rolul contului."
                            action = None
                        else:
                            token = secrets.token_urlsafe(32)
                            session["umn_help_pending_action"] = {
                                "token": token, "action": action, "created": int(time.time()),
                                "user": session.get("username"),
                            }
                            result["action"] = action
                            result["approval_token"] = token
                    elif capability.get("method") == "GET":
                        result["action"] = action
                        result["action_mode"] = "inspect"
            return jsonify(result)
        except requests.Timeout:
            return jsonify(ok=False,error="Admin AI gateway nu a răspuns la timp. Încearcă din nou."),504
        except Exception as exc:
            return jsonify(ok=False,error=str(exc)[:600]),502


    @bp.post("/api/help/inspect")
    def help_inspect_action():
        if not session.get("username"):
            return jsonify(ok=False, error="Login required"), 401
        if not secrets.compare_digest(str(request.headers.get("X-CSRF-Token", "")),
                                      str(session.get("csrf", ""))):
            return jsonify(ok=False, error="CSRF validation failed"), 403
        payload = request.get_json(silent=True) or {}
        action = payload.get("action")
        if not isinstance(action, dict) or not isinstance(action.get("args", {}), dict):
            return jsonify(ok=False, error="Cererea de verificare nu este validă."), 400
        name = str(action.get("name") or "")
        args = action.get("args", {})
        try:
            capability = _capability(name, write=False)
            if not capability or capability.get("confirmation") is not False or capability.get("method") != "GET":
                return jsonify(ok=False, error="Această verificare nu este permisă de registrul UMN."), 403
            role = str((context_provider() or {}).get("account", {}).get("role") or "")
            if role not in capability.get("roles", []):
                return jsonify(ok=False, error="Rolul contului nu permite această verificare."), 403
            path = str(capability.get("path") or "")
            placeholders = re.findall(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", path)
            for key in placeholders:
                value = str(args.get(key) or "")
                if not value or len(value) > 160 or value in {".", ".."} or "/" in value or "\\\\" in value:
                    return jsonify(ok=False, error="Parametru de cale invalid: " + key), 400
                if key == "project_id" and not re.fullmatch(r"[A-Za-z0-9]{6,64}", value):
                    return jsonify(ok=False, error="ID-ul proiectului Modrinth este invalid."), 400
                if key == "job_id" and not re.fullmatch(r"[A-Za-z0-9_-]{8,100}", value):
                    return jsonify(ok=False, error="ID-ul operațiunii este invalid."), 400
                if key == "kind" and value not in {"mods", "plugins"}:
                    return jsonify(ok=False, error="Categoria trebuie să fie mods sau plugins."), 400
                path = path.replace("{" + key + "}", quote(value, safe=""))
            query = {}
            allowed_query = set((capability.get("args") or {}).keys()) - set(placeholders)
            for key in allowed_query:
                if key in args and args[key] is not None:
                    query[key] = str(args[key])[:500]
            if name == "catalog_list" and str(args.get("kind") or "") not in {"minecraft", "software"}:
                return jsonify(ok=False, error="Tipul de catalog solicitat nu este permis."), 400
            if name in {"files_list", "server_file_read"}:
                relative = Path(str(query.get("path") or ""))
                blocked = {"runtime", "database", "backups", ".git", ".ssh", "secrets", "credentials"}
                if (relative.is_absolute() or any(part in {"..", "."} or part.lower() in blocked
                                                   or part.startswith(".") for part in relative.parts)
                        or relative.name.lower() in {"server.properties", "ops.json", "whitelist.json",
                                                     "usercache.json", "banned-ips.json", "banned-players.json"}
                        or relative.suffix.lower() in {".key", ".pem", ".p12", ".pfx", ".env"}):
                    return jsonify(ok=False, error="Calea solicitată conține date protejate și a fost blocată."), 403
            result = _local_get(path, query)
            if name == "console_read" and isinstance(result, dict):
                log = str(result.get("log") or "")[-5000:]
                log = re.sub(r"(?i)(password|secret|token|api[_-]?key|private[_-]?key)(\s*[=:]\s*)[^\s,;]+",
                             r"\1\2[redacted]", log)
                result = {"log": log, "crash_detected": bool(result.get("crash_detected"))}
            elif name in {"files_list", "server_file_read"} and isinstance(result, dict) and result.get("type") == "directory":
                blocked_names = {"runtime", "database", "backups", ".git", ".ssh", "secrets", "credentials"}
                result["entries"] = [item for item in result.get("entries", [])
                                     if isinstance(item, dict) and str(item.get("name") or "").lower() not in blocked_names
                                     and not str(item.get("name") or "").startswith(".")]
            elif name in {"files_list", "server_file_read"} and isinstance(result, dict) and result.get("type") == "file":
                content = str(result.get("content") or "")[:5000]
                content = re.sub(r"(?i)(password|secret|token|api[_-]?key|private[_-]?key)(\s*[=:]\s*)[^\s,;]+",
                                 r"\1\2[redacted]", content)
                result = {"type": "file", "content": content, "truncated": len(str(result.get("content") or "")) > 5000}
            serialized = json.dumps(result, ensure_ascii=False, default=str)
            if len(serialized) > 9000:
                result = {"summary": serialized[:8500], "truncated": True}
            return jsonify(ok=True, name=name, description=str(capability.get("description") or "")[:240],
                           result=result)
        except Exception as exc:
            return jsonify(ok=False, error=str(exc)[:400]), 502

    @bp.post("/api/help/prepare")
    def help_prepare_action():
        if not session.get("username"): return jsonify(ok=False,error="Login required"),401
        if not secrets.compare_digest(str(request.headers.get("X-CSRF-Token","")),str(session.get("csrf",""))): return jsonify(ok=False,error="CSRF validation failed"),403
        payload=request.get_json(silent=True) or {}; action=payload.get("action")
        if not isinstance(action,dict) or not isinstance(action.get("args",{}),dict):
            return jsonify(ok=False,error="Acțiunea propusă nu este validă."),400
        capability=_capability(str(action.get("name") or ""),write=True)
        if not capability or capability.get("confirmation") is not True:
            return jsonify(ok=False,error="Acțiunea nu este autorizată de registrul Admin."),403
        role=(context_provider() or {}).get("account",{}).get("role")
        if role not in capability.get("roles",[]) or not _role_allows_action(role,action["name"]):
            return jsonify(ok=False,error="Rolul contului nu permite această operațiune."),403
        if action["name"]=="mod_install" and action["args"].get("query"):
            kind=str(action["args"].get("type") or "mods"); query=str(action["args"].get("query") or "")[:120]
            if kind not in {"mods","plugins"} or len(query)<2:
                return jsonify(ok=False,error="Căutarea modului/pluginului este invalidă."),400
            try:
                search=_local_get("/api/addons/search",{"type":kind,"q":query})
                hits=search.get("results") or []
                if not hits: return jsonify(ok=False,error="Nu am găsit un rezultat Modrinth pentru „"+query+"”."),404
                selected=hits[0]; project_id=str(selected.get("project_id") or "")
                if not __import__("re").fullmatch(r"[A-Za-z0-9]{6,64}",project_id):
                    return jsonify(ok=False,error="Modrinth a returnat un identificator invalid."),502
                details=_local_get("/api/addons/project/"+project_id); compatible=details.get("compatible_versions") or []
                if not compatible:
                    return jsonify(ok=False,error="Am găsit proiectul, dar nu există o versiune compatibilă. Nu am instalat nimic."),409
                release=compatible[0]
                action={"name":"mod_install","args":{"type":kind,"version_id":str(release.get("id") or ""),
                    "project_title":str(selected.get("title") or query)[:120],
                    "version_number":str(release.get("version_number") or release.get("name") or "")[:80],
                    "minecraft_version":str(details.get("minecraft_version") or "")[:40],
                    "loader":str(details.get("loader") or "")[:40]}}
            except Exception as exc:
                return jsonify(ok=False,error=str(exc)[:400]),502
        if action["name"]=="mod_install" and not __import__("re").fullmatch(r"[A-Za-z0-9]{6,64}",str(action["args"].get("version_id",""))):
            return jsonify(ok=False,error="Identificatorul versiunii Modrinth este invalid."),400
        if action["name"]=="addon_delete":
            kind=str(action["args"].get("kind") or "mods")
            filename=str(action["args"].get("filename") or "")
            query=str(action["args"].get("query") or "").strip()[:120]
            if kind not in {"mods","plugins"}:
                return jsonify(ok=False,error="Categoria trebuie să fie mods sau plugins."),400
            if not filename and query:
                try:
                    installed=_local_get("/api/addons",{"type":kind}).get("files") or []
                    matches=[item for item in installed if isinstance(item,dict) and
                             (str(item.get("name") or "").casefold()==query.casefold() or
                              query.casefold() in str(item.get("name") or "").casefold())]
                    if len(matches)!=1:
                        return jsonify(ok=False,error=("Nu am găsit un singur fișier potrivit. Fișiere găsite: "+
                            ", ".join(str(item.get("name")) for item in matches[:10]) or "niciunul")+". Alege numele exact."),409
                    filename=str(matches[0].get("name") or "")
                    action["args"]["filename"]=filename
                except Exception as exc:
                    return jsonify(ok=False,error=str(exc)[:400]),502
            if not re.fullmatch(r"[A-Za-z0-9._+-]{1,180}\.jar",filename) or Path(filename).name!=filename:
                return jsonify(ok=False,error="Numele fișierului JAR este invalid sau lipsește."),400
        if action["name"]=="account_user_delete":
            username=str(action["args"].get("username") or "")
            if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}",username) or username==str(session.get("username") or ""):
                return jsonify(ok=False,error="Utilizatorul nu poate fi șters sau numele este invalid."),400
        if action["name"]=="mailbox_create":
            localpart=str(action["args"].get("localpart") or "").strip().lower()
            if not re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}",localpart):
                return jsonify(ok=False,error="Numele căsuței UMN Mail este invalid."),400
            action["args"]={"localpart":localpart,"newsletter_subscribed":action["args"].get("newsletter_subscribed") is True}
        if action["name"]=="mailbox_delete" and not re.fullmatch(r"[a-z0-9][a-z0-9._+-]{0,63}@mail[.]umn[.]internal",str(action["args"].get("confirmation") or "").strip().lower()):
            return jsonify(ok=False,error="Ștergerea căsuței necesită adresa UMN Mail exactă în popup."),400
        if action["name"]=="mail_alias_create":
            address=str(action["args"].get("address") or "").strip().lower()
            if (not re.fullmatch(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?@mail[.]umn[.]internal",address)
                    or ".." in address.split("@",1)[0] or ".-" in address or "-." in address
                    or address.split("@",1)[0] in {"admin","postmaster","abuse","root","security","hostmaster","mailer-daemon"}):
                return jsonify(ok=False,error="Aliasul trebuie să fie o adresă disponibilă @mail.umn.internal."),400
            action["args"]={"address":address}
        if action["name"]=="domain_update":
            label=str(action["args"].get("label") or "").strip().lower()
            if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label):
                return jsonify(ok=False,error="Eticheta domeniului UMN este invalidă."),400
            action["args"]={"label":label}
        if action["name"]=="dashboard_url_update":
            generic=action["args"].get("use_generic") is True
            label=str(action["args"].get("label") or "").strip().lower()
            if not generic and not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",label):
                return jsonify(ok=False,error="Eticheta Dashboard este invalidă."),400
            action["args"]={"label":label,"use_generic":generic}
        if action["name"]=="update_download":
            version=str(action["args"].get("version") or "").strip()
            if not re.fullmatch(r"(?:(?:alpha|beta)_)?v[0-9]+[.][0-9]+(?:[.][0-9]+)?",version):
                return jsonify(ok=False,error="Versiunea actualizării UMN este invalidă."),400
            action["args"]={"version":version}
        if action["name"]=="server_command":
            command=str(action["args"].get("command") or "").strip()
            has_control=any(ord(char)<32 or ord(char)==127 for char in command)
            if not command or len(command)>512 or has_control:
                return jsonify(ok=False,error="Comanda Minecraft trebuie să fie o singură linie, fără caractere de control și maximum 512 caractere."),400
            command=command.lstrip("/")
            if not command:
                return jsonify(ok=False,error="Comanda Minecraft este goală."),400
            action["args"]={"command":command}
        token=secrets.token_urlsafe(32)
        session["umn_help_pending_action"]={"token":token,"action":action,"created":int(time.time()),"user":session.get("username")}
        return jsonify(ok=True,approval_token=token,action=action)

    def _pending(payload):
        pending=session.get("umn_help_pending_action")
        token=str(payload.get("token",""))
        if not isinstance(pending,dict) or not token or not secrets.compare_digest(token,str(pending.get("token",""))):
            return None
        if int(time.time())-int(pending.get("created",0))>_PENDING_TTL or pending.get("user")!=session.get("username"):
            session.pop("umn_help_pending_action",None)
            return None
        return pending

    @bp.post("/api/help/deny")
    def help_deny():
        if not session.get("username"):return jsonify(ok=False,error="Login required"),401
        pending=_pending(request.get_json(silent=True) or {})
        if not pending:return jsonify(ok=False,error="Confirmarea a expirat sau nu este validă."),409
        session.pop("umn_help_pending_action",None)
        return jsonify(ok=True,denied=True)

    @bp.post("/api/help/approve")
    def help_approve():
        if not session.get("username"):return jsonify(ok=False,error="Login required"),401
        pending=_pending(request.get_json(silent=True) or {})
        if not pending:return jsonify(ok=False,error="Confirmarea a expirat sau nu este validă."),409
        action=pending.get("action",{})
        name=action.get("name")
        args=action.get("args",{}) if isinstance(action.get("args"),dict) else {}
        if name=="send_email":
            if str((context_provider() or {}).get("account", {}).get("role") or "")!="Owner":
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=False,error="Trimiterea e-mailurilor în numele Owner-ului este disponibilă numai Owner-ului."),403
            instance_id=str(os.environ.get("UMN_INSTANCE_ID","")).strip()
            ca=Path("runtime/umn-root-ca.crt")
            try:
                admin_address=ipaddress.ip_address(str(os.environ.get("UMN_ADMIN_TAILSCALE_IP","")).strip())
                if admin_address not in ipaddress.ip_network("100.64.0.0/10"):
                    raise RuntimeError("Adresa privată Admin nu este validă.")
                response=requests.post("http://"+str(admin_address)+":8787/api/v1/ai/mail/"+instance_id,
                    json=args,headers={"Accept":"application/json"},timeout=(8,35))
                result=response.json()
                if not response.ok or result.get("ok") is not True:
                    raise RuntimeError(str(result.get("error") or "UMN Mail nu a acceptat mesajul."))
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=True,message="✉️ Mesajul a fost acceptat de UMN Mail pentru livrare către "+", ".join(result.get("recipients",[]))+".")
            except Exception as exc:
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=False,error=str(exc)[:500]),502
        capability=_capability(name,write=True)
        if not capability or capability.get("confirmation") is not True:
            session.pop("umn_help_pending_action",None)
            return jsonify(ok=False,error="Acțiunea nu mai este autorizată de registrul Admin."),403
        role=str((context_provider() or {}).get("account",{}).get("role") or "")
        if role not in capability.get("roles",[]) or not _role_allows_action(role,name):
            session.pop("umn_help_pending_action",None)
            return jsonify(ok=False,error="Rolul contului nu permite această operațiune."),403
        method=str(capability.get("method") or "").upper()
        path=str(capability.get("path") or "")
        if method not in {"POST","PUT","DELETE"} or not path.startswith("/api/") or ".." in path:
            session.pop("umn_help_pending_action",None)
            return jsonify(ok=False,error="Ruta operațiunii nu este permisă."),403
        for key in re.findall(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}",path):
            value=str(args.get(key) or "")
            if not value or len(value)>180 or value in {".",".."} or "/" in value or "\\\\" in value:
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=False,error="Parametru de rută invalid: "+key),400
            path=path.replace("{"+key+"}",quote(value,safe=""))
        data=dict(args)
        one_time_secret=None
        if name=="account_user_create":
            one_time_secret=secrets.token_urlsafe(24)
            data={"username":str(args.get("username","")),"password":one_time_secret,
                  "role":str(args.get("role","Moderator"))}
        elif name=="mailbox_create":
            one_time_secret=secrets.token_urlsafe(28)
            data={"localpart":str(args.get("localpart","")),"password":one_time_secret,
                  "newsletter_subscribed":args.get("newsletter_subscribed") is True}
        if name=="file_save":
            relative=Path(str(data.get("path","")))
            content=str(data.get("content",""))
            blocked={"runtime","database","backups",".git",".ssh","secrets","credentials"}
            if relative.is_absolute() or not relative.parts or any(part in {"..","."} or part.lower() in blocked or part.startswith(".") for part in relative.parts) or relative.suffix.lower() in {".key",".pem",".p12",".pfx",".env"}:
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=False,error="Calea fișierului este protejată și nu poate fi modificată de asistent."),400
            if len(content)>100000 or __import__("re").search(r"(?i)(password|secret|token|api[_-]?key|private[_-]?key)\s*[=:]",content):
                session.pop("umn_help_pending_action",None)
                return jsonify(ok=False,error="Conținutul depășește limita sau pare să conțină secrete; modificarea a fost blocată."),400
        if name=="mod_install" and (data.get("type") not in {"mods","plugins"} or not __import__("re").fullmatch(r"[A-Za-z0-9]{6,64}",str(data.get("version_id","")))):
            session.pop("umn_help_pending_action",None)
            return jsonify(ok=False,error="Identificatorul versiunii Modrinth este invalid."),400
        if name=="account_user_create" and not __import__("re").fullmatch(r"[A-Za-z0-9_-]{3,24}",str(data.get("username",""))):
            session.pop("umn_help_pending_action",None)
            return jsonify(ok=False,error="Numele utilizatorului este invalid."),400
        # Re-enter the existing authenticated Flask route so its role checks,
        # MFA checks, validation and business logic remain authoritative.
        serializer=app.session_interface.get_signing_serializer(app)
        cookie=serializer.dumps(dict(session))
        csrf=session.get("csrf","")
        with app.test_client() as client:
            client.set_cookie(app.config.get("SESSION_COOKIE_NAME","session"),cookie)
            response=client.open(path,method=method,json=data,headers={"X-CSRF-Token":csrf})
            try:result=response.get_json()
            except Exception:result=None
            status=response.status_code
        session.pop("umn_help_pending_action",None)
        if status>=400 or not isinstance(result,dict) or result.get("ok") is False:
            return jsonify(ok=False,error=(result or {}).get("error") or (result or {}).get("message") or "Operațiunea a fost refuzată de dashboard."),status
        message=(result or {}).get("message") or "Operațiunea a fost executată."
        if name=="account_user_create":
            message="Utilizator creat: "+str(data.get("username"))+" · rol "+str(data.get("role"))+". Parola temporară este afișată o singură dată mai jos."
        elif name=="mailbox_create":
            message="Căsuța UMN Mail a fost creată. Parola generată este afișată o singură dată mai jos."
        elif name=="mailbox_delete":
            message="Căsuța UMN Mail a fost ștearsă. Verifică autentificarea 2FA și recreează căsuța înainte de reactivarea ei."
        elif name=="mail_alias_create":
            message="Aliasul UMN Mail a fost configurat: "+str(data.get("address") or "")
        elif name=="mail_alias_delete":
            message="Aliasul UMN Mail a fost șters."
        elif name=="domain_update":
            message="Domeniul UMN a fost actualizat: "+str((result or {}).get("domain",{}).get("fqdn") or data.get("label") or "")
        elif name=="dashboard_url_update":
            message="URL-ul privat Dashboard a fost actualizat. Reînnoirea certificatului HTTPS rulează în fundal."
        elif name=="update_download":
            message="Pachetul UMN "+str(data.get("version") or "")+" a fost descărcat și verificat."
        elif name=="update_install":
            message="Instalarea actualizării UMN a fost pornită. Urmărește progresul în fila Update."
        elif name=="backup_create":
            message="Backup creat: "+str((result or {}).get("name") or "gata")
        elif name=="mod_install":
            message="Instalarea a fost pornită. Verifică progresul în fila Mods/Plugins."
        elif name=="addon_delete":
            message="Fișierul JAR "+str((result or {}).get("deleted") or args.get("filename") or "")+" a fost șters. Repornește serverul pentru a descărca add-on-ul din memorie."
        elif name=="account_user_delete":
            message="Utilizatorul "+str((result or {}).get("deleted") or args.get("username") or "")+" a fost șters."
        response=jsonify(ok=True,message=message,one_time_secret=one_time_secret,
                         secret_label=("Parolă Owner" if name=="account_user_create" else "Parolă UMN Mail" if name=="mailbox_create" else None))
        response.headers["Cache-Control"]="no-store, no-cache, must-revalidate, max-age=0"
        response.headers["Pragma"]="no-cache"
        return response
    app.register_blueprint(bp)
