"""UMN NEXORA identity authenticator and JupyterHub handlers."""
from __future__ import annotations
import asyncio, base64, hashlib, hmac, html, json, logging, os, re, shutil, sqlite3, time, secrets, smtplib, ssl
from email.message import EmailMessage
from urllib.parse import urlencode
from pathlib import Path
from tornado.escape import json_decode, json_encode
from tornado.web import HTTPError, authenticated
from jupyterhub.auth import Authenticator
from jupyterhub.handlers.base import BaseHandler

ROOT=Path(__file__).resolve().parents[1]
NEXORA_DB=Path(os.environ.get("UMN_NEXORA_DB_PATH",ROOT/"runtime"/"umn-cloud-data"/"nexora"/"nexora.sqlite3"))
PBKDF2_ROUNDS=310000
USERNAME_RE=re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,31}$")
EMAIL_RE=re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_\u0060{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
MIN_PASSWORD_LENGTH=12
MAX_PASSWORD_LENGTH=256
EMAIL_CODE_ALPHABET="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
EMAIL_CODE_TTL=900
SIGNUP_HOST="signup.api.umn.internal"
SIGNUP_URL="https://signup.api.umn.internal/nexora/sign-up"
OWNER_PASSWORD=base64.b64decode(os.environ.get("UMN_DASHBOARD_PASSWORD_B64","") or b"").decode("utf-8")

def connect():
 NEXORA_DB.parent.mkdir(parents=True,exist_ok=True)
 db=sqlite3.connect(NEXORA_DB,timeout=20);db.row_factory=sqlite3.Row
 db.execute("PRAGMA journal_mode=WAL");db.execute("PRAGMA foreign_keys=ON");return db

def init_db():
 with connect() as db:
  db.executescript("""
  CREATE TABLE IF NOT EXISTS accounts(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,status TEXT NOT NULL DEFAULT 'active',created_at INTEGER NOT NULL,email_verified_at INTEGER NOT NULL DEFAULT 0);
  CREATE TABLE IF NOT EXISTS pending_signups(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL UNIQUE COLLATE NOCASE,password_salt BLOB NOT NULL,password_hash BLOB NOT NULL,code_salt BLOB NOT NULL,code_hash BLOB NOT NULL,expires_at INTEGER NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,send_count INTEGER NOT NULL DEFAULT 0,last_sent_at INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS schema_migrations(name TEXT PRIMARY KEY,applied_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS sanctions(username TEXT PRIMARY KEY,status TEXT NOT NULL,reason TEXT NOT NULL,created_at INTEGER NOT NULL,expires_at INTEGER,created_by TEXT NOT NULL);
  CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY AUTOINCREMENT,username TEXT NOT NULL,action TEXT NOT NULL,detail TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS jobs(id TEXT PRIMARY KEY,username TEXT NOT NULL,mode TEXT NOT NULL,runner_id TEXT NOT NULL,state TEXT NOT NULL,exit_code INTEGER,duration_ms INTEGER,output TEXT NOT NULL DEFAULT '',created_at INTEGER NOT NULL);
  CREATE TABLE IF NOT EXISTS onboarding_emails(username TEXT PRIMARY KEY COLLATE NOCASE,email TEXT NOT NULL,status TEXT NOT NULL,attempts INTEGER NOT NULL DEFAULT 0,attempted_at INTEGER NOT NULL DEFAULT 0,sent_at INTEGER NOT NULL DEFAULT 0,message_id TEXT NOT NULL,last_error TEXT NOT NULL DEFAULT '');
  CREATE TABLE IF NOT EXISTS nexora_sessions(username TEXT PRIMARY KEY COLLATE NOCASE,started_at INTEGER NOT NULL,deadline INTEGER NOT NULL,budget_seconds INTEGER NOT NULL DEFAULT 300);
  CREATE TABLE IF NOT EXISTS account_limits(username TEXT PRIMARY KEY COLLATE NOCASE,cpu_limit REAL NOT NULL DEFAULT 0,memory_gib INTEGER NOT NULL DEFAULT 16,workspace_limit_mib INTEGER NOT NULL DEFAULT 10240,updated_at INTEGER NOT NULL DEFAULT 0,updated_by TEXT NOT NULL DEFAULT '');
""")
  if "email_verified_at" not in {r[1] for r in db.execute("PRAGMA table_info(accounts)")}:
   db.execute("ALTER TABLE accounts ADD COLUMN email_verified_at INTEGER NOT NULL DEFAULT 0")
  if "email_version" not in {r[1] for r in db.execute("PRAGMA table_info(onboarding_emails)")}:
   db.execute("ALTER TABLE onboarding_emails ADD COLUMN email_version INTEGER NOT NULL DEFAULT 1")

def account(identity):
 identity=str(identity or "").strip()
 if not identity or len(identity)>256:return None
 with connect() as db:
  return db.execute("SELECT username,email,password_salt,password_hash,status,email_verified_at FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",(identity,identity)).fetchone()

def password_matches(row,password):
 if not row or not isinstance(password,str) or not password or len(password)>MAX_PASSWORD_LENGTH:return False
 salt=bytes(row["password_salt"] or b"");stored=bytes(row["password_hash"] or b"")
 if len(salt)!=16 or len(stored)!=32:return False
 digest=hashlib.pbkdf2_hmac("sha256",password.encode("utf-8"),salt,PBKDF2_ROUNDS,dklen=32)
 return hmac.compare_digest(digest,stored)

def _validate_signup(username,email,password):
 username=str(username or "").strip();email=str(email or "").strip().lower()
 if not USERNAME_RE.fullmatch(username) or username.casefold()=="admin":raise ValueError("Alege un nume de utilizator valid. Numele admin este rezervat.")
 if not EMAIL_RE.fullmatch(email) or len(email)>254:raise ValueError("Introdu o adresă de e-mail validă.")
 if not isinstance(password,str) or not MIN_PASSWORD_LENGTH<=len(password)<=MAX_PASSWORD_LENGTH:raise ValueError("Parola trebuie să aibă între 12 și 256 de caractere.")
 return username,email

def create_account(username,email,password):
 raise RuntimeError("Direct NEXORA account creation is disabled. Use create_pending_signup() and verify_pending_signup().")

def render_verification_email_html(email,code):
 e=html.escape(email,quote=True);c=html.escape(code,quote=True)
 return f"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><body style="margin:0;background:#edf2f8;font-family:Arial,sans-serif;color:#14243b"><table width="100%" role="presentation" style="padding:30px;background:#edf2f8"><tr><td align="center"><table width="100%" role="presentation" style="max-width:620px;background:white;border-radius:22px;overflow:hidden"><tr><td style="padding:30px;background:linear-gradient(125deg,#07172d,#12395a,#087e83);color:white"><b style="letter-spacing:4px;color:#8ef0e1">UMN · NEXORA</b><div>SECURE NOTEBOOK PLATFORM</div></td></tr><tr><td style="padding:36px"><h1>Confirmă adresa ta de e-mail</h1><p>Confirmă adresa <b>{e}</b> pentru a activa contul UMN NEXORA.</p><div style="padding:26px 12px;text-align:center;background:#f0fbfa;border:1px solid #b8ece5;border-radius:16px"><div style="font-size:11px;letter-spacing:2px;color:#0f766e">CODUL TĂU DE CONFIRMARE</div><div style="font:800 25px Consolas,monospace;letter-spacing:2px;color:#0b3446;margin-top:12px;overflow-wrap:anywhere">{c}</div><div style="font-size:12px;color:#55717a;margin-top:9px">24 de caractere · litere mari, mici și cifre</div></div><p>Codul expiră în <b>15 minute</b> și poate fi folosit o singură dată.</p><div style="padding:16px;background:#fff8e9;border-left:4px solid #e6a23c">Nu ai solicitat acest cont? Ignoră mesajul. Contul nu va fi creat fără confirmare.</div><p style="font-size:12px;color:#7a8798">Mesaj automat UMN. Nu trimite parola nimănui.</p></td></tr><tr><td align="center" style="padding:18px;background:#f6f8fb;color:#8a97a8;font-size:11px">UMN NEXORA · Private Infrastructure</td></tr></table></td></tr></table></body></html>"""

def _system_mail_credentials():
 sender=json.loads((ROOT/"database"/"mailboxes.json").read_text())["system_sender"]
 if sender.get("email")!="noreply-system@admin.umn.internal" or sender.get("email_send_enabled") is not True:raise RuntimeError("UMN system sender disabled.")
 from cryptography.hazmat.primitives import hashes,serialization
 from cryptography.hazmat.primitives.asymmetric import padding
 pem=base64.b64decode(os.environ["UMN_GH_APP_PRIVATE_KEY_B64"],validate=True)
 key=serialization.load_pem_private_key(pem,password=None)
 password=key.decrypt(base64.b64decode(sender["password_ciphertext"],validate=True),padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),algorithm=hashes.SHA256(),label=b"UMN-MAILBOX-PASSWORD-v1")).decode()
 return sender["email"],password

def _send_system_message(msg,credentials=None):
 sender_email,password=credentials or _system_mail_credentials()
 with smtplib.SMTP_SSL("mail.umn.internal",465,timeout=25,context=ssl.create_default_context()) as smtp:
  smtp.login(sender_email,password)
  smtp.send_message(msg)

def send_verification_email(email,code):
 credentials=_system_mail_credentials();sender_email=credentials[0]
 msg=EmailMessage();msg["Subject"]="Confirmă adresa ta pentru UMN NEXORA";msg["From"]=f"UMN NEXORA <{sender_email}>";msg["To"]=email
 msg.set_content(f"Codul tău UMN NEXORA: {code}\nExpiră în 15 minute. Confirmă la https://signup.api.umn.internal/nexora/verify-email")
 msg.add_alternative(render_verification_email_html(email,code),subtype="html")
 _send_system_message(msg,credentials)

def render_onboarding_email_html(username,email):
 user=html.escape(username,quote=True);address=html.escape(email,quote=True)
 cpus="3 Admin / 4 Personal"
 memory="16 GB RAM per sesiune"
 workspace_raw=os.environ.get("UMN_NEXORA_WORKSPACE_LIMIT","10g").strip()
 workspace=html.escape(re.sub(r"(?i)g$"," GB",workspace_raw))
 extra_guide = """
<h2>Ghid practic extins · 54 de idei pentru proiecte mai bune</h2>
<div class="panel"><h3>01 · Înțelege notebook-ul</h3><p>Un notebook este alcătuit din celule independente. Poți combina cod, explicații și rezultate într-un singur document.</p><p>Rulează celulele în ordinea potrivită și verifică variabilele create de celulele anterioare.</p></div>
<div class="panel"><h3>02 · Folosește kernelul corect</h3><p>Kernelul Python execută codul și păstrează variabilele în memorie pe durata sesiunii.</p><p>Dacă schimbi mediul sau repornești kernelul, rulează din nou celulele necesare.</p></div>
<div class="panel"><h3>03 · Citește traceback-ul</h3><p>Mesajul de eroare indică tipul problemei și linia relevantă. Începe cu ultima linie și urmărește apoi contextul.</p><p>Izolează problema într-un exemplu mic înainte să modifici întregul proiect.</p></div>
<div class="panel"><h3>04 · Măsoară performanța</h3><p>Folosește time.perf_counter pentru a măsura durata operațiilor. Compară aceeași sarcină pe date similare.</p><p>Optimizarea începe cu măsurători, nu cu presupuneri.</p></div>
<div class="panel"><h3>05 · Gestionează memoria</h3><p>Încarcă doar coloanele necesare și eliberează referințele la obiectele mari după utilizare.</p><p>Prelucrează fișierele voluminoase în loturi și evită copiile inutile ale dataseturilor.</p></div>
<div class="panel"><h3>06 · Păstrează structura proiectului</h3><p>Separă codul sursă, datele, rezultatele și documentația în directoare clare.</p><p>Folosește nume descriptive și evită să salvezi fișiere temporare în rădăcina proiectului.</p></div>
<div class="panel"><h3>07 · Scrie funcții reutilizabile</h3><p>Transformă pașii repetați în funcții cu intrări și ieșiri explicite.</p><p>Funcțiile scurte sunt mai ușor de testat, înțeles și reutilizat.</p></div>
<div class="panel"><h3>08 · Validează datele</h3><p>Verifică tipurile, valorile lipsă, duplicatele și intervalele înainte de calcule.</p><p>O validare timpurie previne rezultate greșite care par plauzibile.</p></div>
<div class="panel"><h3>09 · Reproductibilitate</h3><p>Notează versiunile bibliotecilor și parametrii folosiți pentru experimente importante.</p><p>Folosește seed-uri explicite când lucrezi cu operații aleatoare și compari rezultate.</p></div>
<div class="panel"><h3>10 · Vizualizează rezultatele</h3><p>Adaugă titluri, unități, etichete și legende clare graficelor.</p><p>Alege tipul de grafic în funcție de întrebarea pe care o investighezi.</p></div>
<div class="panel"><h3>11 · Lucrează cu CSV</h3><p>Inspectează primele rânduri și schema înainte să procesezi întregul fișier.</p><p>Definește explicit separatorul, encoding-ul și tipurile coloanelor când este necesar.</p></div>
<div class="panel"><h3>12 · Lucrează cu JSON</h3><p>Verifică structura obiectelor și tratează separat câmpurile opționale.</p><p>Nu presupune că toate înregistrările au aceleași chei sau valori.</p></div>
<div class="panel"><h3>13 · Folosește terminalul cu grijă</h3><p>Verifică directorul curent înainte să rulezi comenzi care creează sau șterg fișiere.</p><p>Preferă comenzi explicite și inspectează rezultatul înainte de următorul pas.</p></div>
<div class="panel"><h3>14 · Instalează dependențe responsabil</h3><p>Folosește pachete cunoscute și verifică sursa și versiunea lor.</p><p>Nu executa instalatoare necunoscute și nu introduce tokenuri în comenzi salvate în notebook.</p></div>
<div class="panel"><h3>15 · Salvează des</h3><p>Salvează notebook-ul după modificări semnificative și verifică indicatorul de salvare.</p><p>Checkpoint-urile NEXORA sunt o protecție suplimentară, nu un motiv să ignori butonul Save.</p></div>
<div class="panel"><h3>16 · Înțelege checkpoint-urile</h3><p>Workspace-ul notebook-ului este arhivat periodic și protejat criptografic.</p><p>Fișierele temporare din afara workspace-ului nu sunt garantate după oprirea containerului.</p></div>
<div class="panel"><h3>17 · One‑Shot pentru sarcini scurte</h3><p>Folosește One‑Shot pentru un script punctual care nu are nevoie de stare între execuții.</p><p>Rezultatul include ieșirea standard, erorile, codul de ieșire și durata execuției.</p></div>
<div class="panel"><h3>18 · Notebook pentru explorare</h3><p>Alege notebook-ul când ai nevoie de iterații, rezultate intermediare și explicații lângă cod.</p><p>Separă experimentele de codul final și curăță output-urile inutile.</p></div>
<div class="panel"><h3>19 · RAM standardizată de 16 GB</h3><p>Fiecare sesiune interactivă primește o limită Docker de 16 GiB RAM, cu până la 10 GiB swap ca backing suplimentar. NEXORA păstrează minimum 2,5 GiB RAM fizică pentru host și admite sesiunea doar când există 16 GiB de capacitate combinată RAM/swap.</p><p>Dacă resursele sunt ocupate, sesiunea așteaptă un runner eligibil până la 15 minute; nu supra-alocăm memoria peste backing-ul verificat.</p></div>
<div class="panel"><h3>20 · Alegerea runnerului</h3><p>NEXORA compară runner-ele UMN online și autorizate, apoi selectează unul potrivit pentru încărcarea curentă.</p><p>Dacă backing-ul combinat RAM/swap este ocupat, NEXORA așteaptă până la 15 minute și apoi raportează lipsa capacității, fără să pornească un container subdimensionat.</p></div>
<div class="panel"><h3>21 · Limitele planului Free</h3><p>Free include 3 vCPU, workspace de 10 GB și o limită de 16 GiB RAM per sesiune, susținută de backing RAM/swap și rezerva hostului.</p><p>Acceleratorul virtual MTX 2080 / MTX 3060 este opțional și se configurează direct în JupyterLab. Nu reprezintă o placă video fizică; runtime-ul hibrid folosește CPU.</p></div>
<div class="panel"><h3>22 · Izolarea gVisor</h3><p>Fiecare sesiune rulează într-un container separat cu runtime gVisor, rețea controlată și capabilități Linux restrânse.</p><p>Nu încerca să ocolești izolarea sau să accesezi resursele hostului ori ale altor utilizatori.</p></div>
<div class="panel"><h3>23 · Protejează-ți contul</h3><p>Folosește o parolă unică și nu o introduce în notebook-uri, output-uri sau fișiere partajate.</p><p>Nu publica tokenuri, chei private, cookie-uri sau date personale în proiecte.</p></div>
<div class="panel"><h3>24 · Cere ajutor eficient</h3><p>Descrie pagina, acțiunea, ora aproximativă și mesajul de eroare. Atașează un exemplu minim care reproduce problema.</p><p>Elimină parolele, adresele private, tokenurile și datele altor persoane înainte să trimiți un raport.</p></div>
<h2>Checklist înainte de primul proiect</h2>
<div class="step"><b>✓ Autentificare</b><span>Intră cu identitatea NEXORA confirmată și păstrează parola în siguranță.</span></div>
<div class="step"><b>✓ Notebook</b><span>Deschide Launcher, creează un notebook Python 3 și rulează un print simplu.</span></div>
<div class="step"><b>✓ Fișiere</b><span>Verifică directorul /workspace și creează un folder dedicat proiectului.</span></div>
<div class="step"><b>✓ Resurse</b><span>Ține cont de limita standard de 16 GB RAM și de workspace-ul de 10 GB.</span></div>
<div class="step"><b>✓ Salvare</b><span>Salvează notebook-ul și verifică dacă fișierele importante sunt în workspace.</span></div>
<div class="step"><b>✓ Închidere</b><span>Oprește sesiunea când ai terminat pentru a elibera resursele runnerului.</span></div>
<div class="panel">
<h3>25 · Proiecte cu mai multe fișiere</h3>
<p>Păstrează modulele Python într-un director dedicat și importă funcțiile prin nume explicite.</p>
<p>Folosește un fișier principal mic pentru a porni fluxul de lucru.</p>
</div>
<div class="panel">
<h3>26 · Date curate</h3>
<p>Verifică duplicatele și valorile lipsă înainte de agregări sau antrenarea unui model.</p>
<p>Documentează regulile de curățare pentru ca rezultatele să poată fi reproduse.</p>
</div>
<div class="panel">
<h3>27 · Tipuri de date</h3>
<p>Convertește tipurile în mod explicit și verifică intervalele numerice înainte de calcule.</p>
<p>Tipurile corecte previn erorile subtile și consumul inutil de memorie.</p>
</div>
<div class="panel">
<h3>28 · Bugetează memoria</h3>
<p>Estimează dimensiunea datelor înainte să le încarci integral în RAM.</p>
<p>Alege loturi mai mici când setul de date este mai mare decât memoria disponibilă.</p>
</div>
<div class="panel">
<h3>29 · Evită procesele orfane</h3>
<p>Oprește procesele pornite de experimente atunci când nu mai sunt necesare.</p>
<p>Nu lăsa procese de fundal să consume CPU după ce ai încheiat analiza.</p>
</div>
<div class="panel">
<h3>30 · Păstrează notebook-uri mici</h3>
<p>Mută funcțiile reutilizabile în module Python și lasă notebook-ul pentru orchestrare și explicații.</p>
<p>Un notebook concis se deschide și se revizuiește mai ușor.</p>
</div>
<div class="panel">
<h3>31 · Folosește teste rapide</h3>
<p>Rulează teste mici pentru transformările de date și funcțiile critice.</p>
<p>Testele timpurii reduc timpul petrecut depanând un flux complex.</p>
</div>
<div class="panel">
<h3>32 · Inspectează rezultatele intermediare</h3>
<p>Verifică forma, tipurile și câteva valori după fiecare transformare importantă.</p>
<p>O verificare mică poate opri propagarea unei erori în restul proiectului.</p>
</div>
<div class="panel">
<h3>33 · Separă input și output</h3>
<p>Păstrează fișierele originale într-un director numai pentru citire în logica proiectului.</p>
<p>Scrie rezultatele în directoare explicite și nu suprascrie accidental sursele.</p>
</div>
<div class="panel">
<h3>34 · Documentează parametrii</h3>
<p>Notează valorile pragurilor, seed-urile și opțiunile care schimbă rezultatul.</p>
<p>Parametrii documentați fac experimentele comparabile.</p>
</div>
<div class="panel">
<h3>35 · Folosește grafice potrivite</h3>
<p>Alege histograme pentru distribuții și grafice de linie pentru evoluții ordonate.</p>
<p>Nu folosi efecte vizuale care ascund diferențele reale din date.</p>
</div>
<div class="panel">
<h3>36 · Evită încărcarea inutilă</h3>
<p>Importă bibliotecile necesare și amână operațiile costisitoare până când sunt cerute.</p>
<p>Pornirea mai ușoară lasă mai multe resurse disponibile pentru codul tău.</p>
</div>
<div class="panel">
<h3>37 · Tratează datele externe cu grijă</h3>
<p>Validează fișierele și răspunsurile externe înainte de a le procesa.</p>
<p>Nu executa conținut primit ca text și nu presupune că sursa este de încredere.</p>
</div>
<div class="panel">
<h3>38 · Respectă izolarea</h3>
<p>Nu încerca să accesezi alte containere, procese sau interfețe interne ale runnerului.</p>
<p>Raportează comportamentele neașteptate fără să încerci să ocolești controalele.</p>
</div>
<div class="panel">
<h3>39 · Înțelege limita standard de 16 GB</h3>
<p>Fiecare container are o limită de 16 GiB, susținută de RAM și până la 10 GiB swap; hostul păstrează 2,5 GiB RAM fizică.</p>
<p>Dacă memoria este ocupată, NEXORA folosește backing swap verificat sau așteaptă un runner cu capacitate combinată suficientă.</p>
</div>
<div class="panel">
<h3>40 · Înțelege rezerva hostului</h3>
<p>Fiecare container are o limită de 16 GiB RAM și până la 10 GiB swap backing. Pornirea cere 16 GiB capacitate combinată RAM/swap după păstrarea rezervei de 2,5 GiB RAM fizică pentru host.</p>
<p>Dacă runnerul nu poate păstra și rezerva hostului, NEXORA trebuie să aleagă alt runner eligibil.</p>
</div>
<div class="panel">
<h3>41 · De ce poate fi refuzată pornirea</h3>
<p>Un runner offline, neautorizat sau fără 16 GiB backing RAM/swap disponibil după rezerva fizică a hostului nu poate găzdui în siguranță o sesiune nouă.</p>
<p>Așteaptă revenirea unui runner sau eliberarea resurselor înainte de a reîncerca.</p>
</div>
<div class="panel">
<h3>42 · Protejează rezultatele</h3>
<p>Păstrează copii ale rezultatelor importante în workspace și verifică fișierele după salvare.</p>
<p>Nu considera output-ul afișat temporar drept singura copie a rezultatului.</p>
</div>
<div class="panel">
<h3>43 · Curăță proiectele</h3>
<p>Elimină fișierele temporare și output-urile foarte mari pe care nu le mai folosești.</p>
<p>Un workspace organizat este mai ușor de restaurat și de înțeles.</p>
</div>
<div class="panel">
<h3>44 · Învață din erori</h3>
<p>Citește traceback-ul, identifică prima linie relevantă din codul tău și construiește un exemplu minim.</p>
<p>Schimbă câte un lucru pe rând pentru a identifica exact cauza.</p>
</div>
<div class="panel">
<h3>45 · Verifică mediul înainte de rulare</h3>
<p>Confirmă versiunea Python și importurile necesare pentru proiect.</p>
<p>Nu presupune că un pachet instalat într-o sesiune anterioară există într-un container nou.</p>
</div>
<div class="panel">
<h3>46 · Pregătește un raport</h3>
<p>Include scopul, pașii de reproducere, rezultatul așteptat și rezultatul observat.</p>
<p>Elimină parolele, tokenurile și informațiile personale înainte de partajare.</p>
</div>
<div class="panel">
<h3>47 · Colaborează prin documentație</h3>
<p>Explică ipotezele și deciziile tehnice lângă codul care le implementează.</p>
<p>Un coleg poate relua proiectul fără să ghicească de ce ai ales o anumită abordare.</p>
</div>
<div class="panel">
<h3>48 · Încheie fiecare sesiune</h3>
<p>Salvează, verifică workspace-ul și oprește sesiunea când ai terminat.</p>
<p>Resursele eliberate pot fi folosite de următoarea sesiune UMN.</p>
</div>
   <div class="panel"><h3>49 · Monitorizează resursele live</h3><p>Deschide NEXORA Center pentru CPU, RAM, procese, spațiul workspace-ului și runnerul activ. Valorile se actualizează periodic cât timp panoul este deschis.</p></div>
<div class="panel"><h3>50 · Autosave și Version History</h3><p>Workspace-ul este checkpoint-uit periodic și la oprirea sesiunii. Din NEXORA Center poți vedea versiunile salvate și restaura un checkpoint anterior.</p><p>Înainte de restaurare, starea curentă este salvată pentru a putea reveni dacă restaurarea eșuează.</p></div>
<div class="panel"><h3>51 · Background Jobs</h3><p>Rulează un script într-un container gVisor separat, fără să blochezi notebook-ul interactiv. Poți urmări starea și rezultatul și poți anula un job în curs.</p><p>La expirarea timerului sesiunii, joburile de fundal ale contului sunt oprite.</p></div>
<div class="panel"><h3>52 · Usage Center</h3><p>Vezi numărul de joburi și timpul de execuție pentru ultimele 24 de ore și 30 de zile, împreună cu statisticile de resurse disponibile.</p></div>
<div class="panel"><h3>53 · Collaboration și partajare</h3><p>Poți partaja un checkpoint al workspace-ului cu un alt cont NEXORA, cu permisiune de vizualizare sau de editare a unei copii descărcate.</p><p>Partajarea actuală este bazată pe snapshot; modificările făcute de colaborator nu se sincronizează automat în timp real în workspace-ul proprietarului.</p></div>
<div class="panel"><h3>54 · Timerul sesiunii</h3><p>Fiecare sesiune începe cu 5 minute. Butonul +5 min prelungește sesiunea în pași de câte cinci minute, până la maximum 30 de minute în total.</p><p>Când timerul expiră, containerul interactiv este oprit complet, workspace-ul este checkpoint-uit și joburile de fundal ale utilizatorului sunt anulate.</p></div>
"""
 return f"""<!doctype html>
<html lang="ro"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<style>
@keyframes glow {{0%,100%{{opacity:.55}}50%{{opacity:1}}}}
@keyframes drift {{0%,100%{{transform:translateY(0)}}50%{{transform:translateY(-5px)}}}}
@keyframes sweep {{0%{{background-position:0% 50%}}100%{{background-position:200% 50%}}}}
body{{margin:0;padding:0;background:#edf2f8;color:#15263a;font-family:Arial,Helvetica,sans-serif}}
table{{border-collapse:collapse}}.shell{{width:100%;padding:28px 12px;background:#edf2f8}}
.card{{width:100%;max-width:680px;background:#fff;border-radius:24px;overflow:hidden;box-shadow:0 20px 60px rgba(13,36,60,.14)}}
.hero{{padding:38px 34px;background:linear-gradient(115deg,#07172d,#123b58,#087f83);background-size:200% 200%;animation:sweep 12s ease infinite;color:#fff}}
.brand{{font-size:12px;letter-spacing:5px;font-weight:bold;color:#8ef0e1}}
.hero h1{{font-size:34px;line-height:1.12;margin:18px 0 12px;letter-spacing:-1px}}
.hero p{{font-size:15px;line-height:1.8;color:#d4e7f2;margin:0}}
.body{{padding:34px}}.kicker{{font-size:11px;letter-spacing:2px;text-transform:uppercase;color:#087e83;font-weight:bold}}
h2{{font-size:23px;line-height:1.3;color:#142c43;margin:8px 0 14px}}
p{{font-size:14px;line-height:1.85;color:#53677b}}
.grid{{width:100%;margin:20px 0}}.tile{{background:#f2f8fb;border:1px solid #dceaf0;border-radius:15px;padding:17px 14px;vertical-align:top}}
.tile strong{{display:block;font-size:23px;color:#087e83}}.tile span{{display:block;font-size:10px;letter-spacing:1px;font-weight:bold;color:#31536a;margin-top:5px}}
.tile small{{display:block;font-size:11px;line-height:1.55;color:#6b8191;margin-top:7px}}
.panel{{margin:18px 0;padding:20px 22px;background:#f4faf9;border:1px solid #d7eee8;border-radius:16px}}
.panel h3{{margin:0 0 8px;color:#0c615e;font-size:16px}}.panel p{{margin:0}}
.list{{padding-left:20px;margin:12px 0}}.list li{{padding:0 0 8px;color:#53677b;font-size:13px;line-height:1.7}}
.list li::marker{{color:#0a9b87}}.step{{padding:15px 0;border-bottom:1px solid #e8eef3}}.step:last-child{{border-bottom:0}}
.step b{{display:block;color:#19354d;font-size:14px;margin-bottom:4px}}.step span{{display:block;color:#607589;font-size:12px;line-height:1.7}}
.cta{{display:inline-block;padding:15px 24px;border-radius:12px;background:#0b8d82;color:#fff!important;text-decoration:none;font-size:13px;font-weight:bold;letter-spacing:.5px}}
.footer{{padding:22px 30px;background:#f5f8fb;color:#8495a5;font-size:10px;line-height:1.8;text-align:center}}
@media(max-width:520px){{.hero{{padding:28px 22px}}.hero h1{{font-size:27px}}.body{{padding:24px 20px}}.tile{{padding:13px 10px}}}}
</style></head><body>
<table role="presentation" width="100%" class="shell"><tr><td align="center">
<table role="presentation" class="card" width="100%">
<tr><td class="hero"><div class="brand">UMN · NEXORA</div><h1>Bine ai venit în laboratorul tău Python.</h1><p>Contul tău este activ. De acum poți explora, construi și rula cod în mediul UMN NEXORA.</p></td></tr>
<tr><td class="body">
<div class="kicker">Cont activat cu succes</div><h2>Salut, {user}!</h2>
<p>Adresa <strong>{address}</strong> a fost confirmată. Identitatea ta NEXORA este separată de contul UMN Cloud și de Nextcloud.</p>
<p>Acesta este ghidul tău de început: ce găsești în platformă, cum pornești primul notebook și ce limite are planul Free.</p>
<div class="panel"><h3>Primii pași</h3>
<div class="step"><b>01 · Deschide NEXORA</b><span>Intră în platformă cu numele de utilizator și parola alese la înregistrare.</span></div>
<div class="step"><b>02 · Deschide JupyterLab</b><span>După autentificare, serverul tău pornește și ești trimis în spațiul de lucru Python.</span></div>
<div class="step"><b>03 · Creează un notebook</b><span>Din Launcher alege Notebook → Python 3. Scrie cod în celule și rulează cu Shift + Enter.</span></div>
<div class="step"><b>04 · Salvează proiectul</b><span>Folosește Save pentru notebook. Workspace-ul este salvat periodic prin checkpoint-uri criptate.</span></div></div>
<div class="kicker">Planul tău actual</div><h2>Free · resursele incluse</h2>
<p>Acestea sunt limitele tehnice de bază configurate pentru mediul Free NEXORA:</p>
<table role="presentation" class="grid" width="100%"><tr>
<td class="tile" width="33%"><strong>{cpus}</strong><span>vCPU</span><small>Capacitate CPU per container.</small></td><td width="8"></td>
<td class="tile" width="33%"><strong>{memory}</strong><span>RAM</span><small>Memorie maximă per container.</small></td><td width="8"></td>
<td class="tile" width="33%"><strong>{workspace}</strong><span>WORKSPACE</span><small>Spațiu de lucru al notebook-ului.</small></td>
</tr></table>
<div class="panel"><h3>Accelerator vGPU integrat</h3><p>Alege direct în JupyterLab modelul virtual MTX 2080 sau MTX 3060 și profilul Balanced, Compute, AI, Graphics ori Mixed. Nu există cont VGPU separat, portal de autentificare sau script de asociere. Modelele sunt virtuale: runtime-ul hibrid folosește resursele CPU disponibile și nu pretinde că există o placă video fizică.</p></div>
<h2>Ce poți face în NEXORA?</h2>
<ul class="list">
<li><strong>Notebook-uri Python:</strong> construiește proiecte în celule interactive, combină codul cu explicații și vezi rezultatele imediat.</li>
<li><strong>JupyterLab:</strong> folosește editorul, terminalul și browserul de fișiere pentru a organiza proiectele.</li>
<li><strong>One‑Shot:</strong> trimite un script pentru o execuție punctuală într-un container proaspăt, apoi primește stdout, stderr, codul de ieșire și durata.</li>
<li><strong>Runner adaptiv:</strong> platforma alege runnerul UMN eligibil cu încărcarea cea mai redusă. Nu trebuie să selectezi manual un server.</li>
<li><strong>Resource Monitor live:</strong> urmărește CPU, RAM, procese, workspace și runnerul activ din Control Center.</li>
<li><strong>Autosave și Version History:</strong> checkpoint-uri criptate și restaurarea unei versiuni anterioare.</li>
<li><strong>Background Jobs:</strong> execută scripturi în containere separate și urmărește sau anulează joburile.</li>
<li><strong>Usage Center:</strong> vezi numărul joburilor și timpul de execuție pentru ultimele 24 de ore și 30 de zile.</li>
<li><strong>Collaboration:</strong> partajează checkpoint-uri cu alți utilizatori; editarea se face într-o copie descărcată, fără sincronizare live.</li>
<li><strong>Session Timer:</strong> sesiune inițială de 5 minute, extensii de 5 minute, maximum 30 de minute.</li>
<li><strong>Workspace persistent:</strong> fișierele notebook-ului sunt păstrate în spațiul tău NEXORA și protejate prin checkpoint-uri criptate.</li>
</ul>
<h2>Cum este izolată execuția?</h2>
<p>Codul rulează în containere separate, cu runtime gVisor și limite de resurse. Containerul nu trebuie să poată citi procesele, fișierele, porturile, bazele de date sau secretele hostului și nici spațiile altor utilizatori.</p>
<p>Modul One‑Shot este temporar: la final containerul, rețeaua și fișierele temporare sunt eliminate. Notebook mode folosește un workspace individual, salvat periodic.</p>
<h2>Reguli importante de utilizare</h2>
<ul class="list">
<li>Nu încerca să accesezi hostul, secretele, bazele de date sau fișierele altor utilizatori.</li>
<li>Nu executa malware, atacuri, scanări abuzive, crypto-mining sau cod destinat ocolirii izolării.</li>
<li>Containerul are o limită CPU de 3 vCPU pe Admin Node sau 4 vCPU pe Personal Runner; procesele sunt izolate și nu trebuie să afecteze runnerul ori alți utilizatori.</li>
<li>Nu partaja parola și nu introduce secrete personale în notebook-uri publice sau în cod pe care îl distribui.</li>
</ul>
<div class="panel"><h3>Un exemplu pentru primul tău notebook</h3>
<p style="font-family:Consolas,monospace;background:#0b1c2b;color:#b9f4e3;padding:16px;border-radius:10px;line-height:1.9">name = "NEXORA"<br>for step in range(1, 4):<br>&nbsp;&nbsp;&nbsp;&nbsp;print(f"{{name}} · step {{step}}")</p>
<p>Creează o celulă Python, lipește exemplul și apasă Shift + Enter.</p></div>
<p style="text-align:center;margin:30px 0 12px"><a class="cta" href="https://nexora.umn.internal/home">DESCHIDE UMN NEXORA →</a></p>
<p style="font-size:11px;color:#8798a8">Dacă butonul nu funcționează, copiază adresa: https://nexora.umn.internal/home</p>
<div class="panel"><h3>Resurse standard: 16 GB RAM pentru fiecare sesiune</h3>
<p>Fiecare sesiune Free primește o limită de 16 GiB RAM. NEXORA rezervă capacitatea fizică înainte de pornire și păstrează minimum 2,5 GiB pentru host; dacă resursele sunt ocupate, sesiunea așteaptă un runner eligibil în loc să supra-alocheze memoria.</p>
</div>
<h2>Ghid extins: cum lucrezi eficient</h2>
 {extra_guide}
<div class="step"><b>05 · Organizează proiectele</b><span>Folosește foldere separate pentru experimente, date brute, rezultate și notebook-uri finale. Denumește fișierele clar și păstrează un README pentru fiecare proiect important.</span></div>
<div class="step"><b>06 · Lucrează incremental</b><span>Rulează celule mici, verifică rezultatele și salvează după modificări importante. Dacă un calcul durează mult, măsoară-l și încearcă o variantă mai eficientă înainte să mărești volumul datelor.</span></div>
<div class="step"><b>07 · Încarcă date cu grijă</b><span>Verifică dimensiunea fișierelor și formatul lor. Pentru seturi mari, citește doar coloanele necesare și folosește procesare în bucăți pentru a limita consumul de RAM.</span></div>
<div class="step"><b>08 · Înțelege mediul</b><span>Notebook-ul rulează într-un container izolat. Nu presupune că memoria temporară, procesele sau pachetele instalate în afara workspace-ului vor rămâne după închiderea sesiunii.</span></div>
<div class="step"><b>09 · Protejează-ți datele</b><span>Nu pune parole, tokenuri API sau chei private direct în notebook-uri pe care le exporți. Șterge datele sensibile din output înainte să distribui un proiect.</span></div>
<h2>Limitele planului Free, explicate</h2>
<ul class="list">
<li><strong>CPU:</strong> 3 vCPU pe Admin Node și 4 vCPU pe Personal Runner, în funcție de runnerul selectat.</li>
<li><strong>RAM:</strong> limită de 16 GiB RAM per sesiune, cu până la 10 GiB swap; admiterea cere 16 GiB backing combinat după rezerva de 2,5 GiB RAM fizică a hostului.</li>
<li><strong>Workspace:</strong> spațiul temporar de lucru are limita configurată în planul Free și este salvat prin checkpoint-uri criptate.</li>
<li><strong>VGPU:</strong> selectezi MTX 2080 sau MTX 3060 și profilul direct în JupyterLab; nu este necesar cont VGPU separat.</li>
<li><strong>Disponibilitate:</strong> pornirea depinde de existența unui runner UMN online, autorizat, cu 16 GiB backing RAM/swap disponibili după rezerva de 2,5 GiB RAM fizică a hostului și spațiu suficient pentru workspace-ul de 10 GB.</li>
<li><strong>Utilizare responsabilă:</strong> limita CPU este aplicată la nivel de container; activitatea susținută nu oprește automat o sesiune activă.</li>
</ul>
<h2>Depanare rapidă</h2>
<div class="step"><b>Serverul încă pornește?</b><span>Așteaptă verificarea runnerului și lansarea containerului. Prima pornire pe un runner nou poate necesita pregătirea runtime-ului gVisor și descărcarea imaginii NEXORA.</span></div>
<div class="step"><b>Notebook-ul nu răspunde?</b><span>Reîncarcă pagina după câteva secunde. Dacă problema persistă, oprește sesiunea din controlul JupyterHub și pornește-o din nou; workspace-ul persistent este separat de containerul temporar.</span></div>
<div class="step"><b>Ai o eroare Python?</b><span>Citește traceback-ul de la ultima celulă, verifică numele variabilelor și versiunile pachetelor. O eroare de cod nu înseamnă automat că runnerul sau contul este defect.</span></div>
<div class="step"><b>Nu găsești un fișier?</b><span>Verifică folderul curent al notebook-ului și browserul de fișiere JupyterLab. Folosește căi relative pentru proiectele păstrate în workspace.</span></div>
<p>Acest ghid descrie comportamentul curent al planului Free. Limitele tehnice pot fi ajustate în funcție de capacitatea infrastructurii UMN; containerul primește 16 GiB RAM numai după rezervarea sigură a capacității, iar runnerul păstrează minimum 2,5 GiB pentru host.</p>
</td></tr>
<tr><td class="footer"><strong>UMN · NEXORA</strong><br>Mesaj automat de bun venit. Nu răspunde cu parola sau cu date de autentificare.<br>Contul NEXORA este independent de UMN Cloud / Nextcloud.<br>Dacă nu ai creat acest cont, contactează administratorul UMN.</td></tr>
</table></td></tr></table></body></html>"""

def send_onboarding_email(username,email):
 credentials=_system_mail_credentials();sender_email=credentials[0]
 digest=hashlib.sha256(username.casefold().encode("utf-8")).hexdigest()[:32]
 msg=EmailMessage()
 msg["Subject"]="UMN NEXORA · Ghidul complet de bun venit (ediția 5)"
 msg["From"]=f"UMN NEXORA <{sender_email}>"
 msg["To"]=email
 msg["Message-ID"]=f"<nexora-welcome-v5-{digest}@umn.internal>"
 msg.set_content(
  f"Bine ai venit în UMN NEXORA, {username}!\n"
  "Contul tău a fost confirmat. Deschide https://nexora.umn.internal/home\n"
  f"Plan Free: 3 vCPU pe Admin sau 4 vCPU pe Personal Runner, 16 GB RAM per sesiune, "
  f"{os.environ.get('UMN_NEXORA_WORKSPACE_LIMIT','10g')} workspace; acceleratorul vGPU virtual MTX 2080 / MTX 3060 este opțional și se selectează din JupyterLab.\n"
  "NEXORA folosește runnerul eligibil cel mai puțin încărcat și sandbox-uri izolate.")
 msg.add_alternative(render_onboarding_email_html(username,email),subtype="html")
 _send_system_message(msg,credentials)

def deliver_onboarding_email(username):
 """Idempotent per NEXORA username; failed deliveries are retried, sent rows never resend."""
 init_db();now=int(time.time());username=str(username or "").strip()
 with connect() as db:
  db.execute("BEGIN IMMEDIATE")
  row=db.execute("SELECT username,email,status,email_verified_at FROM accounts WHERE username=? COLLATE NOCASE",(username,)).fetchone()
  if not row or row["status"]!="active" or int(row["email_verified_at"] or 0)<=0:
   db.rollback();return {"sent":False,"reason":"account_not_verified"}
  existing=db.execute("SELECT status,attempts,attempted_at,email_version FROM onboarding_emails WHERE username=? COLLATE NOCASE",(row["username"],)).fetchone()
  if existing and existing["status"]=="sent" and int(existing["email_version"] or 1)>=5:
   db.commit();return {"sent":False,"reason":"already_sent"}
  if existing and existing["status"]=="sending" and now-int(existing["attempted_at"] or 0)<900:
   db.commit();return {"sent":False,"reason":"delivery_in_progress"}
  attempts=(int(existing["attempts"]) if existing else 0)+1
  if attempts>8:
   db.commit();return {"sent":False,"reason":"retry_limit"}
  message_id=f"<nexora-welcome-v5-{hashlib.sha256(row['username'].casefold().encode()).hexdigest()[:32]}@umn.internal>"
  db.execute("""INSERT INTO onboarding_emails(username,email,status,attempts,attempted_at,sent_at,message_id,last_error,email_version)
   VALUES(?,?,'sending',?,?,0,?,'',5)
   ON CONFLICT(username) DO UPDATE SET email=excluded.email,status='sending',attempts=excluded.attempts,attempted_at=excluded.attempted_at,message_id=excluded.message_id,last_error='',email_version=5""",
   (row["username"],row["email"],attempts,now,message_id))
  db.commit()
 try:
  send_onboarding_email(row["username"],row["email"])
 except Exception as exc:
  with connect() as db:
   db.execute("UPDATE onboarding_emails SET status='failed',last_error=? WHERE username=? COLLATE NOCASE",(str(exc)[:500],row["username"]))
  return {"sent":False,"reason":"smtp_failed","error":str(exc)[:240]}
 with connect() as db:
  db.execute("UPDATE onboarding_emails SET status='sent',sent_at=?,last_error='' WHERE username=? COLLATE NOCASE",(int(time.time()),row["username"]))
 return {"sent":True,"reason":"sent"}

def deliver_pending_onboarding_emails(limit=250):
 init_db()
 with connect() as db:
  users=[r["username"] for r in db.execute("""SELECT a.username FROM accounts a
   LEFT JOIN onboarding_emails o ON o.username=a.username COLLATE NOCASE
   WHERE a.status='active' AND a.email_verified_at>0 AND (o.username IS NULL OR o.email_version<5 OR o.status='failed' OR (o.status='sending' AND o.attempted_at<?))
   ORDER BY a.created_at LIMIT ?""",(int(time.time())-900,max(1,min(int(limit),1000)))).fetchall()]
 results={"sent":0,"already_sent":0,"failed":0,"skipped":0}
 for name in users:
  result=deliver_onboarding_email(name)
  if result["sent"]:results["sent"]+=1
  elif result["reason"]=="already_sent":results["already_sent"]+=1
  elif result["reason"] in {"smtp_failed","retry_limit"}:results["failed"]+=1
  else:results["skipped"]+=1
 return results
def create_pending_signup(username,email,password):
 init_db();username,email=_validate_signup(username,email,password);now=int(time.time());salt=secrets.token_bytes(16);ph=hashlib.pbkdf2_hmac("sha256",password.encode(),salt,PBKDF2_ROUNDS,dklen=32)
 code="".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24));cs=secrets.token_bytes(16)
 with connect() as db:
  if db.execute("SELECT 1 FROM accounts WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,email)).fetchone():raise ValueError("Numele de utilizator sau e-mailul sunt deja folosite.")
  if db.execute("SELECT 1 FROM pending_signups WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",(username,email)).fetchone():raise ValueError("Există deja o confirmare în așteptare. Cere retrimiterea codului.")
  db.execute("INSERT INTO pending_signups VALUES(?,?,?,?,?,?,?,?,?,?,?)",(username,email,salt,ph,cs,hashlib.sha256(cs+code.encode()).digest(),now+900,0,1,now,now))
 try:send_verification_email(email,code)
 except Exception as exc:
  with connect() as db:db.execute("UPDATE pending_signups SET last_sent_at=0 WHERE email=?",(email,))
  raise RuntimeError("E-mailul de confirmare nu a putut fi trimis.") from exc

def resend_pending_signup(email):
 now=int(time.time());email=email.strip().lower()
 with connect() as db:
  row=db.execute("SELECT * FROM pending_signups WHERE email=? COLLATE NOCASE",(email,)).fetchone()
  if not row:raise ValueError("Nu există o confirmare în așteptare.")
  if row["expires_at"]<=now:db.execute("DELETE FROM pending_signups WHERE email=?",(email,));raise ValueError("Codul a expirat. Începe din nou.")
  if row["send_count"]>=5:raise ValueError("Limita de retrimiteri a fost atinsă.")
  if row["last_sent_at"] and now-row["last_sent_at"]<60:raise ValueError("Așteaptă un minut înainte de retrimitere.")
  code="".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") for _ in range(24));salt=secrets.token_bytes(16)
  db.execute("UPDATE pending_signups SET code_salt=?,code_hash=?,expires_at=?,attempts=0,send_count=send_count+1,last_sent_at=? WHERE email=?",(salt,hashlib.sha256(salt+code.encode()).digest(),now+900,now,email))
 try:send_verification_email(email,code)
 except Exception as exc:raise RuntimeError("Codul nu a putut fi retrimis.") from exc

def verify_pending_signup(email,code):
 email=email.strip().lower();code=code.strip()
 if not re.fullmatch(r"[A-Za-z0-9]{24}",code):raise ValueError("Codul trebuie să aibă exact 24 de caractere alfanumerice.")
 now=int(time.time())
 with connect() as db:
  row=db.execute("SELECT * FROM pending_signups WHERE email=? COLLATE NOCASE",(email,)).fetchone()
  if not row:raise ValueError("Nu există o confirmare în așteptare.")
  if row["expires_at"]<=now or row["attempts"]>=10:db.execute("DELETE FROM pending_signups WHERE email=?",(email,));raise ValueError("Cod expirat sau prea multe încercări.")
  digest=hashlib.sha256(bytes(row["code_salt"])+code.encode()).digest()
  if not hmac.compare_digest(bytes(row["code_hash"]),digest):db.execute("UPDATE pending_signups SET attempts=attempts+1 WHERE email=?",(email,));raise ValueError("Cod incorect.")
  username=row["username"];db.execute("INSERT INTO accounts(username,email,password_salt,password_hash,status,created_at,email_verified_at) VALUES(?,?,?,?,?,?,?)",(username,row["email"],row["password_salt"],row["password_hash"],"active",now,now));db.execute("DELETE FROM pending_signups WHERE email=?",(email,))
 return username

def purge_legacy_accounts():
 """Deprecated destructive cleanup; disabled to preserve every NEXORA account and workspace."""
 return 0

def sanction(username):
 init_db()
 with connect() as db:row=db.execute("SELECT status,expires_at FROM sanctions WHERE username=?",(username,)).fetchone()
 if not row:return None
 if row["expires_at"] and int(row["expires_at"])<=int(time.time()):
  # Expired sanctions are ignored for access checks but retained as history.
  return None
 return dict(row)

class UMNIdentityAuthenticator(Authenticator):
 async def authenticate(self,handler,data):
  username=str(data.get("username","")).strip();password=str(data.get("password",""))
  if not username or not password or len(password)>1024:return None
  # The existing DASHBIRD owner credential is accepted only for the reserved NEXORA admin identity.
  owner_password=OWNER_PASSWORD
  if username=="admin" and owner_password and hmac.compare_digest(password,owner_password):return "admin"
  row=account(username)
  if not row or row["status"]!="active" or int(row["email_verified_at"] or 0)<=0 or not password_matches(row,password):return None
  blocked=sanction(row["username"])
  if blocked and blocked["status"] in {"suspended","banned"}:return None
  return row["username"]

_onboarding_batch_task=None

def schedule_onboarding_email_migration():
 """Send the current welcome edition to verified legacy accounts in the background."""
 global _onboarding_batch_task
 if _onboarding_batch_task is not None and not _onboarding_batch_task.done():return
 async def run_batch():
  try:
   result=await asyncio.to_thread(deliver_pending_onboarding_emails,1000)
   logging.getLogger("umn-nexora").info("NEXORA welcome-email migration batch: %s",result)
  except Exception:
   logging.getLogger("umn-nexora").exception("NEXORA welcome-email migration batch failed.")
 _onboarding_batch_task=asyncio.create_task(run_batch())

class NexoraHomeHandler(BaseHandler):
 async def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  schedule_onboarding_email_migration()
  identity=await self.get_current_user()
  if identity is not None:
   self.redirect("/hub/")
   return
  page=ROOT/"server"/"templates"/"nexora_home.html"
  if not page.is_file():raise HTTPError(503,"NEXORA home page template is unavailable.")
  self.set_header("Content-Type","text/html; charset=utf-8")
  self.finish(page.read_text(encoding="utf-8"))

class NexoraUpdatesHandler(BaseHandler):
 async def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self.set_header("Content-Type","text/html; charset=utf-8")
  self.finish("""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#07111f"><title>UMN NEXORA · Actualizări</title><style>body{margin:0;background:#07111f;color:#eaf5ff;font:15px/1.7 system-ui}main{max-width:900px;margin:8vh auto;padding:24px}.card{padding:22px;margin:14px 0;border:1px solid #24415a;border-radius:18px;background:#102239}.tag{color:#72f0d0;font:11px monospace;letter-spacing:2px}h1{font-size:clamp(34px,6vw,58px);line-height:1.05}h2{margin:8px 0}p,li{color:#a9bfd2}.back{color:#72f0d0}</style><main><p class="tag">UMN · NEXORA / CHANGELOG</p><h1>Actualizări NEXORA</h1><p>Jurnalul funcționalităților, îmbunătățirilor și corecțiilor platformei.</p>
  <article class="card"><span class="tag">24 DEC 2026 · PLATFORM</span><h2>Accelerator vGPU nativ</h2><p>Configurarea MTX 2080 / MTX 3060 și a profilurilor Balanced, Compute, AI, Graphics și Mixed se face direct din JupyterLab. Nu mai este necesar un cont VGPU separat sau un script de asociere.</p></article>
  <article class="card"><span class="tag">24 DEC 2026 · PERSONAL RUNNERS</span><h2>Personal Runners</h2><p>NEXORA poate selecta Personal Runners cu 4 vCPU și 16 GB RAM, în funcție de disponibilitate și de verificările de admitere.</p></article>
  <article class="card"><span class="tag">24 DEC 2026 · AI CACHE</span><h2>Cache AI MTX 3060</h2><p>Pregătirea cache-ului RealVisXL și FastWan folosește backing storage persistent, descărcări reluabile, verificări SHA-256 și montare read-only în sesiune.</p></article>
  <article class="card"><span class="tag">24 DEC 2026 · SECURITY</span><h2>Izolare păstrată</h2><p>gVisor, root filesystem read-only, workspace persistent și checkpoint-uri criptate rămân parte din modelul de securitate.</p></article>
  <article class="card"><span class="tag">21 DEC 2026 · RUNTIME</span><h2>VGPU hybrid runtime 3.0</h2><p>Runtime-ul hibrid și verificările driverului au fost extinse pentru selecția modelului virtual și profilurile de execuție.</p></article>
  <p><a class="back" href="/home">← Înapoi la prezentarea NEXORA</a> · <a class="back" href="/hub/login">Deschide JupyterHub →</a></p></main></html>""")

class NexoraLandingHandler(NexoraHomeHandler):
 pass

class NexoraSignupBaseHandler(BaseHandler):
 # Signup has its own browser-scoped CSRF token. JupyterHub's normal anonymous
 # token also incorporates request identity, which can vary across mobile
 # network/proxy hops. The random HttpOnly SameSite cookie is the secret; the
 # hidden form token is an HMAC of that secret. XSRF checks remain mandatory.
 _signup_session_cookie="umn_nexora_signup_session"
 _signup_csrf_message=b"umn-nexora-signup-xsrf-v1"

 def _signup_session(self,create=False):
  session=self.get_cookie(self._signup_session_cookie)
  if session and re.fullmatch(r"[A-Za-z0-9_-]{40,}",session):
   return session
  if not create:return None
  session=secrets.token_urlsafe(48)
  self.set_cookie(self._signup_session_cookie,session,path="/",secure=True,
                  httponly=True,samesite="Lax",max_age=12*60*60)
  return session

 def _signup_csrf_token(self,session):
  return hmac.new(session.encode("ascii"),self._signup_csrf_message,
                  hashlib.sha256).hexdigest().encode("ascii")

 @property
 def xsrf_token(self):
  session=self._signup_session(create=True)
  return self._signup_csrf_token(session)

 def check_xsrf_cookie(self):
  if self.request.method in self._xsrf_safe_methods:return
  session=self._signup_session()
  supplied=(self.get_body_argument("_xsrf",None)
            or self.request.headers.get("X-Xsrftoken")
            or self.request.headers.get("X-Csrftoken"))
  if not session or not supplied:
   raise HTTPError(403,"NEXORA request verification is missing or expired. Reload the signup page.")
  expected=self._signup_csrf_token(session).decode("ascii")
  if not hmac.compare_digest(str(supplied),expected):
   raise HTTPError(403,"NEXORA request verification does not match this browser session. Reload the signup page.")

 def write_error(self,status_code,**kwargs):
  if status_code==403:
   self.set_header("Cache-Control","no-store")
   self.set_header("Content-Type","text/html; charset=utf-8")
   self.finish("<!doctype html><meta charset=utf-8><title>UMN NEXORA · Request blocked</title>"
    "<main style='font:16px system-ui;max-width:620px;margin:8vh auto;padding:30px;background:#132139;color:#e5edf8;border-radius:18px'>"
    "<h1>UMN NEXORA</h1><p>Verificarea cererii a expirat sau nu mai corespunde acestei sesiuni de browser.</p>"
    "<p>Reîncarcă formularul și încearcă din nou.</p>"
    "<a style='color:#65d5c4' href='https://signup.api.umn.internal/nexora/sign-up'>Înapoi la înregistrare</a></main>")
   return
  super().write_error(status_code,**kwargs)

 def canonical_host(self):
  if self.request.host.split(":",1)[0].lower()!=SIGNUP_HOST:self.redirect(SIGNUP_URL);return False
  return True
class NexoraSignupHandler(NexoraSignupBaseHandler):
 def _form(self,msg=""):
  e=f"<p>{html.escape(msg)}</p>" if msg else "";self.set_header("Cache-Control","no-store")
  self.finish("""<!doctype html><meta charset=utf-8><title>UMN NEXORA Signup</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:24px}main{max-width:620px;margin:5vh auto;background:#132139;padding:30px;border-radius:18px}input{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;background:#091426;color:white}button{padding:12px;background:#65d5c4;border:0;border-radius:8px}</style><main><h1>Crează contul NEXORA.</h1><p>Activarea contului necesită codul de verificare UMN din 24 de caractere.</p>"""+e+"""<form method='post' action='/nexora/sign-up'>"""+self.xsrf_form_html()+"""<input name='username' placeholder='Nume de utilizator' minlength='3' maxlength='32' required><input name='email' type='email' placeholder='Adresă de e-mail' required><input name='password' type='password' placeholder='Parolă (minimum 12 caractere)' minlength='12' required><input name='password_confirm' type='password' placeholder='Confirmă parola' minlength='12' required><label><input style='width:auto' type='checkbox' name='terms' value='yes' required> Accept termenii NEXORA.</label><button>Trimite codul de verificare</button></form></main>""")
 def get(self):
  if self.canonical_host():self._form()
 def post(self):
  if not self.canonical_host():return
  u=self.get_body_argument("username","");e=self.get_body_argument("email","").lower();p=self.get_body_argument("password","")
  if self.get_body_argument("terms","")!="yes" or p!=self.get_body_argument("password_confirm",""):self.set_status(400);return self._form("Check terms and password confirmation.")
  try:create_pending_signup(u,e,p)
  except ValueError as x:
   if "confirmare în așteptare" in str(x):
    self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}));return
   self.set_status(400);return self._form(str(x))
  except RuntimeError:
   self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e,"delivery":"retry"}));return
  self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}))
class NexoraVerifyEmailHandler(NexoraSignupBaseHandler):
 def _form(self,e,msg=""):
  e=html.escape(e,quote=True);m=f"<p>{html.escape(msg)}</p>" if msg else "";self.set_header("Cache-Control","no-store")
  self.finish("""<!doctype html><meta charset=utf-8><title>Verify NEXORA email</title><main style='font:16px system-ui;max-width:620px;margin:8vh auto;background:#132139;color:white;padding:30px;border-radius:18px'><h1>Confirm your email</h1><p>Enter the 24-character code. It expires in 15 minutes.</p>"""+m+"""<form method='post' action='/nexora/verify-email'>"""+self.xsrf_form_html()+"""<input type='email' name='email' value='"""+e+"""' required><input name='code' minlength='24' maxlength='24' pattern='[A-Za-z0-9]{24}' autocomplete='one-time-code' required><button>Verify and create account</button></form><form method='post' action='/nexora/resend-code'>"""+self.xsrf_form_html()+"""<input type='hidden' name='email' value='"""+e+"""'><button>Resend code</button></form></main>""")
 def get(self):
  if self.canonical_host():self._form(self.get_argument("email",""),"Delivery failed; use resend." if self.get_argument("delivery","") else "")
 def post(self):
  if not self.canonical_host():return
  e=self.get_body_argument("email","");c=self.get_body_argument("code","")
  try:
   username=verify_pending_signup(e,c)
   delivery=deliver_onboarding_email(username)
   if not delivery.get("sent") and delivery.get("reason") not in {"already_sent","delivery_in_progress"}:
    self.log.warning("NEXORA welcome email delivery deferred for %s: %s",username,delivery.get("reason"))
  except ValueError as x:self.set_status(400);return self._form(e,str(x))
  self.redirect("https://nexora.umn.internal/hub/login")
class NexoraResendCodeHandler(NexoraSignupBaseHandler):
 def post(self):
  if not self.canonical_host():return
  e=self.get_body_argument("email","")
  try:resend_pending_signup(e)
  except (ValueError,RuntimeError) as x:self.set_status(400);return NexoraVerifyEmailHandler._form(self,e,str(x))
  self.redirect("https://signup.api.umn.internal/nexora/verify-email?"+urlencode({"email":e}))
class NexoraLabRedirectHandler(BaseHandler):
 @authenticated
 def get(self):
  # Compatibility route: spawn the user's default server, then open JupyterLab.
  self.redirect("/hub/spawn?"+urlencode({"next":"/hub/user-redirect/lab"}))


class NexoraAccountHandler(BaseHandler):
 @authenticated
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  username=html.escape(self.current_user.name)
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>NEXORA account settings</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:24px}
  main{max-width:640px;margin:5vh auto;background:#132139;padding:28px;border-radius:18px}
  input{padding:12px;border-radius:8px;border:1px solid #405575;background:#091426;color:#fff}
  button{padding:12px 18px;border:0;border-radius:9px;background:#a83c4c;color:white;font-weight:800}
  a{color:#65d5c4}</style><main><h1>NEXORA account</h1><p>Signed in as <b>"""+username+"""</b>.</p>
  <p>Your NEXORA identity, notebooks and account data are independent of UMN Cloud/Nextcloud.</p>
  <h2>Delete this NEXORA account</h2><p>This permanently deletes this NEXORA identity and its saved NEXORA workspace. Your UMN Cloud/Nextcloud account and files are not changed.</p>
  <form method='post' action='/hub/nexora/account'>"""+self.xsrf_form_html()+"""
  <label>Confirm with your NEXORA password</label><input name='password' type='password' autocomplete='current-password' required>
  <p><label><input type='checkbox' name='confirm' value='yes' required> I understand this permanently deletes my NEXORA account and workspace.</label></p>
  <button type='submit'>Delete NEXORA account permanently</button></form><p><a href='/hub/nexora'>Back to NEXORA</a></p></main>""")
 @authenticated
 async def post(self):
  username=self.current_user.name
  password=self.get_body_argument("password","")
  if self.get_body_argument("confirm","")!="yes":
   raise HTTPError(400,"Explicit account-deletion confirmation is required.")
  row=account(username)
  if not password_matches(row,password):
   raise HTTPError(403,"The NEXORA password is incorrect.")
  user=self.current_user
  try:
   for server_name,spawner in list(user.spawners.items()):
    if spawner.pending:
     raise HTTPError(409,"A NEXORA server operation is in progress. Wait for it to finish, then retry account deletion.")
    if spawner.active or spawner.state:
     await self.stop_single_user(user,server_name)
   self.users.delete(user.orm_user)
  except HTTPError:
   raise
  except Exception as exc:
   raise HTTPError(503,"NEXORA servers could not be stopped and removed safely; the account and workspace were preserved.") from exc
  from server.umn_nexora_spawner import workspace_path
  base=workspace_path(username)
  for item in base.parent.glob(base.name+".*"):
   if item.is_file() or item.is_symlink():item.unlink(missing_ok=True)
   elif item.is_dir():shutil.rmtree(item)
  with connect() as db:
   db.execute("DELETE FROM jobs WHERE username=?",(username,))
   db.execute("DELETE FROM sanctions WHERE username=?",(username,))
   db.execute("DELETE FROM accounts WHERE username=? COLLATE NOCASE",(username,))
   db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",
    (username,"account.delete","User requested permanent NEXORA account deletion.",int(time.time())))
  self.redirect("/hub/logout")



class NexoraRootRestartHandler(BaseHandler):
 @authenticated
 def get(self):
  # Return Hub-native XSRF token and the current persisted container mode.
  self.set_header("Cache-Control","no-store, max-age=0")
  self.set_header("Content-Type","text/html; charset=utf-8")
  spawner=self.current_user.spawners.get("")
  root_mode=bool(getattr(spawner,"root_mode",False))
  self.finish(f'<div data-root-mode="{str(root_mode).lower()}">{self.xsrf_form_html()}</div>')

 @authenticated
 async def post(self):
  """Checkpoint and recreate only this user's container in the requested UID mode."""
  user=self.current_user
  spawner=user.spawners.get("")
  from server.umn_nexora_spawner import UMNNexoraSpawner
  if not isinstance(spawner,UMNNexoraSpawner):
   raise HTTPError(409,"The active server is not a managed NEXORA container.")
  requested=self.get_body_argument("root_mode",None)
  if requested not in ("true","false"):
   raise HTTPError(400,"root_mode must be true or false.")
  target_mode=requested=="true"
  self.set_header("Cache-Control","no-store, max-age=0")

  # Serialize mode changes per user's spawner. JupyterHub's periodic server
  # health check also sets Spawner.pending="check"; that harmless poll must
  # finish before stop_single_user, but must not make ROOT OFF fail with 409.
  lock=getattr(spawner,"_root_mode_change_lock",None)
  if lock is None:
   lock=asyncio.Lock()
   spawner._root_mode_change_lock=lock
  if lock.locked():
   raise HTTPError(409,"Another NEXORA container-mode change is already in progress.")
  async with lock:
   for attempt in range(100):
    pending=spawner.pending
    if pending in ("spawn","stop"):
     raise HTTPError(409,f"A NEXORA {pending} operation is already in progress.")
    if pending!="check":
     break
    await asyncio.sleep(0.1)
   else:
    raise HTTPError(409,"JupyterHub is still checking the NEXORA server; retry the mode change in a moment.")

   if not (spawner.active or spawner.state or spawner.container_id):
    raise HTTPError(409,"Start your NEXORA server normally before changing container mode.")
   previous_mode=bool(spawner.root_mode)
   previous_session=(spawner.session_started_at,spawner.session_deadline,spawner.session_budget_seconds)
   if target_mode==previous_mode:
    self.finish(json_encode({"ok":True,"mode":"root-container-uid-0" if target_mode else "normal-user-uid-1000",
     "redirect_url":"/hub/user-redirect/lab"}))
    return
   spawner.root_mode=target_mode

   async def wait_for_server(require_container,timeout_seconds=300):
    deadline=asyncio.get_running_loop().time()+timeout_seconds
    while asyncio.get_running_loop().time()<deadline:
     if getattr(spawner,"_failed",False):
      future=getattr(spawner,"_spawn_future",None)
      failure=future.exception() if future and future.done() else None
      raise RuntimeError(f"NEXORA spawn failed while changing container mode: {failure!r}")
     pending=spawner.pending
     proxy_pending=bool(getattr(spawner,"_proxy_pending",False))
     if pending is None and not proxy_pending:
      if require_container and spawner.container_id and spawner.port and spawner.host:
       return
      if not require_container and not spawner.container_id:
       return
     await asyncio.sleep(0.2)
    raise RuntimeError("NEXORA did not finish its Hub stop/spawn transition within 300 seconds.")

   try:
    # Hub stop checkpoints the encrypted workspace before removing the old container.
    # JupyterHub may return after slow_stop_timeout while the stop task is still running,
    # so wait for the pending flag to clear before starting the replacement container.
    self.log.info("NEXORA mode transition requested user=%s old_root=%s new_root=%s",user.name,previous_mode,target_mode)
    await self.stop_single_user(user,"")
    await wait_for_server(False)
    spawner.session_started_at,spawner.session_deadline,spawner.session_budget_seconds=previous_session
    # A slow spawn may return a progress response before its future is done.
    # Do not tell the browser to reload until the new container is really ready.
    await self.spawn_single_user(user,"")
    await wait_for_server(True)
   except Exception as exc:
    spawner.root_mode=previous_mode
    self.log.exception("NEXORA container-mode restart failed for user=%s target_root=%s",user.name,target_mode)
    # If the new mode failed after the previous container was removed, recover
    # service in the previous UID mode rather than leaving the user without a server.
    try:
     if not spawner.container_id and spawner.pending is None:
      await self.spawn_single_user(user,"")
      await wait_for_server(True)
      self.log.warning("NEXORA recovered user=%s in previous root_mode=%s after failed transition.",user.name,previous_mode)
    except Exception:
     self.log.exception("NEXORA could not recover the previous container mode for user=%s.",user.name)
    raise HTTPError(503,"Container-mode restart failed. The previous UID mode was restored when possible; the encrypted workspace checkpoint remains protected.") from exc
   self.finish(json_encode({"ok":True,"mode":"root-container-uid-0" if target_mode else "normal-user-uid-1000",
    "redirect_url":"/hub/user-redirect/lab"}))



class NexoraOneShotHandler(BaseHandler):
 @authenticated
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self.finish("""<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>
  <title>UMN NEXORA · One-Shot</title><style>
  body{font:15px system-ui;background:#0b1220;color:#e5edf8;margin:0;padding:24px}main{max-width:1100px;margin:auto}
  textarea{width:100%;height:420px;background:#07101d;color:#d9f5e9;border:1px solid #30445f;border-radius:12px;padding:16px;font:14px/1.5 ui-monospace,monospace;box-sizing:border-box}
  button{margin:12px 0;padding:11px 18px;border:0;border-radius:9px;background:#65d5c4;color:#071321;font-weight:800}
  pre{white-space:pre-wrap;background:#07101d;padding:16px;border-radius:12px;min-height:100px}</style>
  <main><h1>UMN NEXORA · One-Shot</h1><p>Each RUN starts a new gVisor sandbox. Its container and temporary filesystem are destroyed when execution finishes.</p>
  <form id='nexora-xsrf' hidden>"""+self.xsrf_form_html()+"""</form>
  <textarea id=code spellcheck=false>print("Hello from UMN NEXORA!")</textarea><button onclick=run()>RUN IN FRESH CONTAINER</button><pre id=output>Ready.</pre></main>
  <script>async function run(){const b=document.querySelector('button'),o=document.querySelector('#output');b.disabled=true;o.textContent='Starting isolated container…';
  try{const r=await fetch('/hub/nexora/api/oneshot',{method:'POST',headers:{'Content-Type':'application/json','X-XSRFToken':document.querySelector('#nexora-xsrf input[name="_xsrf"]').value},body:JSON.stringify({code:document.querySelector('#code').value})});const d=await r.json();o.textContent=(d.stdout||'')+(d.stderr?'\\n[stderr]\\n'+d.stderr:'')+'\\nExit code: '+d.exit_code+' · '+d.duration_ms+' ms';}
  catch(e){o.textContent='Execution failed: '+e.message;}finally{b.disabled=false;}}</script>""")
 @authenticated
 async def post(self):
  data=json_decode(self.request.body or b"{}");code=str(data.get("code",""))
  if not code.strip() or len(code.encode("utf-8"))>1024*1024:raise HTTPError(400,"Code must contain 1 byte to 1 MiB.")
  from server.umn_nexora_spawner import run_oneshot
  started=int(time.time())
  try:result=await run_oneshot(self.current_user.name,code)
  except Exception as exc:raise HTTPError(503,str(exc)[:500])
  job_id=secrets.token_hex(12);init_db()
  with connect() as db:
   db.execute("INSERT INTO jobs(id,username,mode,runner_id,state,exit_code,duration_ms,output,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    (job_id,self.current_user.name,"one-shot",result["runner_id"],"completed" if result["exit_code"]==0 else "failed",result["exit_code"],result["duration_ms"],(result["stdout"]+result["stderr"])[-200000:],started))
   db.execute("INSERT INTO audit(username,action,detail,created_at) VALUES(?,?,?,?)",(self.current_user.name,"oneshot.run",f"runner={result['runner_id']};exit={result['exit_code']}",started))
  result["job_id"]=job_id;self.finish(json_encode(result))

class NexoraAdminHandler(BaseHandler):
 async def get(self):
  identity=await self.get_current_user()
  if not getattr(identity,"admin",False):raise HTTPError(403)
  init_db()
  with connect() as db:
   jobs=[dict(x) for x in db.execute("SELECT id,username,mode,runner_id,state,exit_code,duration_ms,created_at FROM jobs ORDER BY created_at DESC LIMIT 100")]
   bans=[dict(x) for x in db.execute("SELECT username,status,reason,created_at,expires_at,created_by FROM sanctions ORDER BY created_at DESC")]
  self.finish("<h1>UMN NEXORA · Admin</h1><p><a href='/hub/admin'>Manage JupyterHub users and servers</a></p><h2>Recent executions</h2><pre>"+json.dumps(jobs,indent=2)+"</pre><h2>Sanctions</h2><pre>"+json.dumps(bans,indent=2)+"</pre>")

class NexoraAcceleratorHandler(BaseHandler):
 """NEXORA-native CPU / virtual accelerator selection; no separate VGPU identity."""
 def _settings_table(self):
  with connect() as db:
   db.execute("""CREATE TABLE IF NOT EXISTS nexora_accelerator_settings(
    username TEXT PRIMARY KEY COLLATE NOCASE,mode TEXT NOT NULL DEFAULT 'cpu',
    instance_id TEXT NOT NULL DEFAULT '',profile TEXT NOT NULL DEFAULT 'balanced',
    updated_at INTEGER NOT NULL,accelerator_model TEXT NOT NULL DEFAULT 'mtx2080')""")
   columns={r[1] for r in db.execute("PRAGMA table_info(nexora_accelerator_settings)")}
   if "accelerator_model" not in columns:
    db.execute("ALTER TABLE nexora_accelerator_settings ADD COLUMN accelerator_model TEXT NOT NULL DEFAULT 'mtx2080'")
   legacy=db.execute("SELECT username,instance_id FROM nexora_accelerator_settings WHERE instance_id<>''").fetchall()
   if legacy:
    from server import umn_vgpu
    for item in legacy:
     model="mtx2080"
     try:
      with umn_vgpu.db_connect() as vgpu_db:
       instance=vgpu_db.execute("SELECT config FROM instances WHERE id=?",(item["instance_id"],)).fetchone()
      if instance:
       candidate=str(json.loads(instance["config"] or "{}").get("accelerator_model","mtx2080")).lower()
       if candidate in {"mtx2080","mtx3060"}:model=candidate
     except Exception:
      # Preserve the selected association when its legacy config cannot be
      # read; the native API can still be selected explicitly by the user.
      continue
     db.execute("UPDATE nexora_accelerator_settings SET accelerator_model=?,instance_id='' WHERE username=? COLLATE NOCASE",
      (model,item["username"]))

 def _driver_status(self):
  spawner=self.current_user.spawners.get("")
  if not spawner or not getattr(spawner,"container_id",None) or not getattr(spawner,"runner",None):
   return {"ok":False,"installed":False,"code":"NEXORA_SERVER_NOT_RUNNING",
    "message":"Imaginea NEXORA nu este activă; driverul va fi instalat numai după alegerea VGPU."}
  from server.umn_nexora_spawner import command
  probe=command(spawner.runner,["docker","exec",spawner.container_id,"python","-c",
   "import importlib.util,json,pathlib; p=pathlib.Path('/opt/umn-vgpu-driver/pyproject.toml'); s=importlib.util.find_spec('vgpu_driver'); h={}; err='';\ntry:\n v=__import__('vgpu_driver') if s else None; h=v.healthcheck() if v else {}\nexcept Exception as e: err=type(e).__name__+': '+str(e)[:180]\nprint(json.dumps({'source_ready':p.is_file(),'installed':bool(s),'protocol':h.get('protocol'),'driver_version':h.get('driver_version'),'valid':h.get('ok') is True,'error':err}))"],
   timeout=20,check=False)
  raw=(probe.stdout or b"").decode("utf-8","replace").strip()
  try:data=json.loads(raw.splitlines()[-1])
  except Exception:data={}
  ready=data.get("source_ready") is True
  installed=data.get("installed") is True
  valid=installed and data.get("valid") is True and data.get("protocol")=="umn-vgpu/1" and data.get("driver_version")=="3.0.0"
  return {"ok":ready and (not installed or valid),"installed":installed,"valid":valid,
   "protocol":data.get("protocol"),"driver_version":data.get("driver_version"),
   "code":None if ready and (not installed or valid) else "VGPU_DRIVER_SOURCE_MISSING_OR_INCOMPATIBLE",
   "message":("Driver VGPU disponibil; se instalează doar când alegi VGPU." if ready and not installed else
    "Driver vgpu-driver 3.0.0 instalat și protocol verificat." if valid else
    "Driverul VGPU este prezent, dar nu este activ/valid în modul accelerator curent; schimbarea pe CPU va înlocui containerul." if ready and installed else
    "Imaginea NEXORA nu conține sursa validă a driverului VGPU.")}

 @authenticated
 def get(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  self._settings_table()
  driver=self._driver_status()
  with connect() as db:
   row=db.execute("SELECT mode,profile,accelerator_model FROM nexora_accelerator_settings WHERE username=? COLLATE NOCASE",
    (self.current_user.name,)).fetchone()
  spawner=self.current_user.spawners.get("")
  saved=getattr(spawner,"accelerator_selection",None) if spawner else None
  selected=dict(row) if row else (dict(saved) if isinstance(saved,dict) else {"mode":"cpu","profile":"balanced","accelerator_model":"mtx2080"})
  self.finish(json_encode({"ok":True,"driver":driver,"selection":selected,
   "models":[{"id":"mtx2080","label":"MTX 2080"},{"id":"mtx3060","label":"MTX 3060"}],
   "profiles":["balanced","compute","ai","graphics","mixed"]}))

 @authenticated
 async def post(self):
  self.set_header("Cache-Control","no-store, max-age=0")
  try:data=json_decode(self.request.body or b"{}")
  except Exception:raise HTTPError(400,"Invalid accelerator JSON.")
  self._settings_table()
  mode=str(data.get("mode","")).lower()
  if mode not in {"cpu","vgpu"}:raise HTTPError(400,"mode must be cpu or vgpu.")
  model=str(data.get("model","mtx2080")).strip().lower()
  profile=str(data.get("profile","balanced")).strip().lower()
  if model not in {"mtx2080","mtx3060"}:raise HTTPError(400,"Modelul acceleratorului nu este acceptat.")
  if profile not in {"balanced","compute","ai","graphics","mixed"}:raise HTTPError(400,"Profil VGPU invalid.")
  driver=self._driver_status()
  if mode=="vgpu" and not driver["ok"]:raise HTTPError(409,driver["message"])
  user=self.current_user
  spawner=user.spawners.get("")
  if not spawner:raise HTTPError(409,"Serverul NEXORA nu este configurat.")
  with connect() as db:
   previous=db.execute("SELECT mode,profile,accelerator_model FROM nexora_accelerator_settings WHERE username=? COLLATE NOCASE",
    (user.name,)).fetchone()
  saved=getattr(spawner,"accelerator_selection",None)
  previous=dict(previous) if previous else (dict(saved) if isinstance(saved,dict) else {"mode":"cpu","profile":"balanced","accelerator_model":"mtx2080"})
  target={"mode":mode,"profile":profile,"accelerator_model":model}
  force_cpu_rotation=(mode=="cpu" and bool(driver.get("installed")))
  # A saved preference is not proof that the running container actually uses
  # it. Older transitions could persist the DB row while a stale CPU container
  # remained active. Only skip a restart when the live Docker environment also
  # matches the requested mode/model/profile.
  active_runtime_matches=False
  if getattr(spawner,"container_id",None) and getattr(spawner,"runner",None):
   try:
    from server.umn_nexora_spawner import command
    probe=command(spawner.runner,["docker","inspect","-f","{{json .Config.Env}}",spawner.container_id],timeout=20,check=False)
    if probe.returncode==0:
     live_env=json.loads(probe.stdout.decode("utf-8","replace") or "[]")
     live_env=dict(item.split("=",1) for item in live_env if isinstance(item,str) and "=" in item)
     active_runtime_matches=(live_env.get("UMN_VGPU_MODE","cpu")==mode and
      (mode=="cpu" or (live_env.get("UMN_VGPU_MODEL")==model and live_env.get("UMN_VGPU_PROFILE")==profile)))
   except Exception:
    self.log.exception("Could not verify the live NEXORA accelerator environment; a corrective restart will be attempted.")
  if previous==target and not force_cpu_rotation and active_runtime_matches:
   self.finish(json_encode({"ok":True,"unchanged":True,"mode":mode,"model":model,"profile":profile,
    "restart_required":False,"message":"Acceleratorul selectat este deja activ și verificat în container."}))
   return
  from server.umn_nexora_spawner import UMNNexoraSpawner
  if not isinstance(spawner,UMNNexoraSpawner):
   raise HTTPError(409,"Serverul activ nu este un container NEXORA gestionat.")
  lock=getattr(spawner,"_accelerator_change_lock",None)
  if lock is None:lock=asyncio.Lock();spawner._accelerator_change_lock=lock
  if lock.locked():raise HTTPError(409,"O altă schimbare de accelerator este deja în curs.")
  async with lock:
   for attempt in range(100):
    pending=spawner.pending
    if pending in ("spawn","stop"):raise HTTPError(409,f"Operația NEXORA {pending} este deja în curs.")
    if pending!="check":break
    await asyncio.sleep(0.1)
   else:raise HTTPError(409,"JupyterHub verifică încă serverul; încearcă din nou în câteva secunde.")
   active=bool(spawner.active or spawner.state or spawner.container_id)
   with connect() as db:
    db.execute("INSERT INTO nexora_accelerator_settings(username,mode,instance_id,profile,updated_at,accelerator_model) VALUES(?,?, '',?,?,?) "
     "ON CONFLICT(username) DO UPDATE SET mode=excluded.mode,instance_id='',profile=excluded.profile,updated_at=excluded.updated_at,accelerator_model=excluded.accelerator_model",
     (user.name,mode,profile,int(time.time()),model))
   # Keep the choice in JupyterHub's own persisted Spawner state as well as
   # NEXORA SQLite. clear_state() intentionally leaves this preference intact.
   spawner.accelerator_selection=target.copy()
   if not active:
    self.finish(json_encode({"ok":True,"mode":mode,"model":model,"profile":profile,
     "restart_required":False,"message":"Setarea acceleratorului a fost salvată pentru următoarea pornire."}))
    return
   previous_session=(spawner.session_started_at,spawner.session_deadline,spawner.session_budget_seconds)
   async def wait_for_server(require_container,timeout_seconds=360):
    deadline=asyncio.get_running_loop().time()+timeout_seconds
    while asyncio.get_running_loop().time()<deadline:
     if getattr(spawner,"_failed",False):
      future=getattr(spawner,"_spawn_future",None)
      failure=future.exception() if future and future.done() else None
      raise RuntimeError(f"NEXORA spawn failed during {mode.upper()} accelerator transition: {failure!r}")
     pending=spawner.pending;proxy_pending=bool(getattr(spawner,"_proxy_pending",False))
     if pending is None and not proxy_pending:
      if require_container and spawner.container_id and spawner.port and spawner.host:return
      if not require_container and not spawner.container_id:return
     await asyncio.sleep(0.2)
    raise RuntimeError(f"NEXORA did not finish its {mode.upper()} accelerator restart within 360 seconds.")
   try:
    self.log.info("NEXORA native accelerator transition user=%s mode=%s model=%s profile=%s",user.name,mode,model,profile)
    await self.stop_single_user(user,"")
    await wait_for_server(False)
    spawner.session_started_at,spawner.session_deadline,spawner.session_budget_seconds=previous_session
    await self.spawn_single_user(user,"")
    await wait_for_server(True)
    from server.umn_nexora_spawner import command
    if mode=="cpu":
     verify=command(spawner.runner,["docker","exec",spawner.container_id,"python","-c",
      "import importlib.util,os; assert os.environ.get('UMN_VGPU_MODE','cpu')=='cpu'; assert importlib.util.find_spec('vgpu_driver') is None"],
      timeout=20,check=False)
    else:
     verify=command(spawner.runner,["docker","exec",spawner.container_id,"python","-c",
      f"import os,vgpu_driver; assert os.environ.get('UMN_VGPU_MODE')=='vgpu'; assert os.environ.get('UMN_VGPU_MODEL')=={model!r}; assert os.environ.get('UMN_VGPU_PROFILE')=={profile!r}; vgpu_driver.require_driver()"],
      timeout=20,check=False)
    if verify.returncode!=0:
     detail=(verify.stderr or verify.stdout or b"").decode("utf-8","replace")[-800:]
     raise RuntimeError("Accelerator container verification failed: "+detail)
   except Exception as exc:
    with connect() as db:
     db.execute("INSERT INTO nexora_accelerator_settings(username,mode,instance_id,profile,updated_at,accelerator_model) VALUES(?,?, '',?,?,?) "
      "ON CONFLICT(username) DO UPDATE SET mode=excluded.mode,instance_id='',profile=excluded.profile,updated_at=excluded.updated_at,accelerator_model=excluded.accelerator_model",
      (user.name,previous["mode"],previous["profile"],int(time.time()),previous["accelerator_model"]))
    spawner.accelerator_selection={"mode":previous["mode"],"accelerator_model":previous["accelerator_model"],"profile":previous["profile"]}
    spawner.log.exception("NEXORA accelerator transition failed; restoring previous preference user=%s",user.name)
    try:
     if not spawner.container_id and spawner.pending is None:
      await self.spawn_single_user(user,"");await wait_for_server(True)
    except Exception:spawner.log.exception("Could not recover previous NEXORA server after accelerator transition failure.")
    raise HTTPError(503,"Schimbarea acceleratorului a eșuat. Preferința anterioară a fost restaurată; checkpoint-ul workspace-ului este păstrat.") from exc
  self.finish(json_encode({"ok":True,"mode":mode,"model":model,"profile":profile,
   "restart_required":True,"redirect_url":"/hub/user-redirect/lab",
   "message":("CPU activat." if mode=="cpu" else f"VGPU {model.upper()} activat cu profilul {profile}.")}))


def configure(c):
 init_db()
 c.JupyterHub.authenticator_class=UMNIdentityAuthenticator
 c.JupyterHub.spawner_class="server.umn_nexora_spawner.UMNNexoraSpawner"
 c.Spawner.default_url="/lab"
 # One authoritative deadline for remote provisioning and single-user readiness.
 c.Spawner.start_timeout=3600
 c.Spawner.http_timeout=180
 c.Authenticator.allow_all=True
 c.Authenticator.admin_users={"admin"}
 # JupyterHub automatically prefixes every extra_handler with /hub/.
 # Keep patterns relative here; forms and API clients use the resulting /hub/nexora/* URLs.
 # /home is a public Nginx alias to /hub/nexora. Do not register /hub/home:
 # JupyterHub already owns that protected route and would redirect guests to login.
 from server.umn_nexora_features import extra_handlers as nexora_feature_handlers
 c.JupyterHub.extra_handlers=[(r"/nexora/?$",NexoraLandingHandler),(r"/nexora/updates/?$",NexoraUpdatesHandler),(r"/lab/?$",NexoraLabRedirectHandler),
  (r"/nexora/account",NexoraAccountHandler),(r"/nexora/oneshot",NexoraOneShotHandler),
  (r"/nexora/api/oneshot",NexoraOneShotHandler),(r"/nexora/api/root-restart",NexoraRootRestartHandler),(r"/nexora/api/accelerator",NexoraAcceleratorHandler),(r"/nexora/admin",NexoraAdminHandler),*nexora_feature_handlers()]
