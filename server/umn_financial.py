"""UMN internal banking, virtual cards, Shop and checkout."""
import hashlib,hmac,json,os,re,secrets,sqlite3,time
from pathlib import Path
from datetime import datetime,timezone
from urllib.parse import urlencode
from flask import Blueprint,abort,current_app,jsonify,redirect,render_template_string,request,session
import requests
from requests.adapters import HTTPAdapter
bp=Blueprint("umn_financial",__name__)
ROOT=Path(os.environ.get("UMN_BANK_DATA","database/finance-shop"))
_ADMIN_HTTP_ADAPTER=HTTPAdapter(pool_connections=8,pool_maxsize=32,max_retries=0,pool_block=False)
def _admin_http_request(method,url,*,payload=None,params=None,timeout=(2,90)):
 headers={"Accept":"application/json","Accept-Encoding":"identity","Connection":"keep-alive","User-Agent":"UMN-Finance/1.0"}
 prepared=requests.Request(method,url,json=payload,params=params,headers=headers).prepare()
 return _ADMIN_HTTP_ADAPTER.send(prepared,stream=False,timeout=timeout,verify=True,cert=None,proxies={})
FEATURES={"visitor_start":"Solicitare pornire Minecraft","visitor_stop":"Solicitare oprire Minecraft","visitor_restart":"Solicitare restart Minecraft","custom_domain":"Domeniu personalizat","headers":"Antete HTTP","nonce_csp":"CSP cu nonce","embeds":"Embed-uri sigure","password_pages":"Pagini protejate"}
def commit(c):
 c.commit()
 # The database is in WAL mode. Checkpoint committed pages before the Admin
 # Vault snapshots the main SQLite file, otherwise recent orders/cards could
 # remain only in the transient -wal sidecar.
 checkpoint=c.execute("PRAGMA wal_checkpoint(FULL)").fetchone()
 if checkpoint and int(checkpoint[0]) != 0:
  raise RuntimeError("UMN Shop database WAL checkpoint is busy; persistent snapshot was not advanced.")
 persist=current_app.config.get("UMN_FINANCE_DB_PERSIST")
 if callable(persist):persist()
def db():
 ROOT.mkdir(parents=True,exist_ok=True);c=sqlite3.connect(ROOT/"bank.sqlite3",timeout=20);c.row_factory=sqlite3.Row;c.execute("PRAGMA journal_mode=WAL")
 c.executescript("""CREATE TABLE IF NOT EXISTS institutions(owner TEXT PRIMARY KEY,bank_id TEXT UNIQUE NOT NULL,name TEXT NOT NULL,legal_name TEXT NOT NULL,description TEXT NOT NULL,country TEXT NOT NULL,currency TEXT NOT NULL,website TEXT NOT NULL,contact_email TEXT NOT NULL,created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS accounts(owner TEXT PRIMARY KEY,account_id TEXT UNIQUE NOT NULL,balance_minor INTEGER NOT NULL DEFAULT 0,created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS cards(card_id TEXT PRIMARY KEY,owner TEXT NOT NULL,network TEXT NOT NULL,pan_digest TEXT UNIQUE NOT NULL,last4 TEXT NOT NULL,exp_month INTEGER NOT NULL,exp_year INTEGER NOT NULL,cvv_digest TEXT NOT NULL,holder TEXT NOT NULL,design TEXT NOT NULL,status TEXT NOT NULL,created INTEGER NOT NULL,pan_cipher TEXT);
 CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY AUTOINCREMENT,owner TEXT NOT NULL,kind TEXT NOT NULL,amount_minor INTEGER NOT NULL,reference TEXT UNIQUE NOT NULL,metadata TEXT NOT NULL,created INTEGER NOT NULL);
 CREATE TABLE IF NOT EXISTS orders(order_id TEXT PRIMARY KEY,owner TEXT NOT NULL,plan TEXT NOT NULL,months INTEGER NOT NULL,features TEXT NOT NULL,amount_minor INTEGER NOT NULL,status TEXT NOT NULL,invoice TEXT UNIQUE NOT NULL,created INTEGER NOT NULL,paid_at INTEGER);
 CREATE TABLE IF NOT EXISTS checkout(token_hash TEXT PRIMARY KEY,order_id TEXT UNIQUE NOT NULL,owner TEXT NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS domain_handoffs(token_hash TEXT PRIMARY KEY,owner TEXT NOT NULL,target_host TEXT NOT NULL,expires INTEGER NOT NULL,consumed INTEGER NOT NULL DEFAULT 0);
 CREATE TABLE IF NOT EXISTS licenses(license_id TEXT PRIMARY KEY,owner TEXT NOT NULL,order_id TEXT UNIQUE NOT NULL,plan TEXT NOT NULL,features TEXT NOT NULL,starts INTEGER NOT NULL,expires INTEGER NOT NULL,status TEXT NOT NULL);
 CREATE TABLE IF NOT EXISTS card_shares(card_id TEXT NOT NULL,owner TEXT NOT NULL,grantee TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'ACTIVE',created INTEGER NOT NULL,PRIMARY KEY(card_id,grantee));
 CREATE TABLE IF NOT EXISTS subscriptions(
 subscription_id TEXT PRIMARY KEY,owner TEXT NOT NULL,plan TEXT NOT NULL,card_id TEXT NOT NULL,
 status TEXT NOT NULL,amount_minor INTEGER NOT NULL,started_at INTEGER NOT NULL,
 period_start INTEGER NOT NULL,period_end INTEGER NOT NULL,next_charge_at INTEGER NOT NULL,
 carry_tokens INTEGER NOT NULL DEFAULT 0,carry_messages INTEGER NOT NULL DEFAULT 0,
 carry_processing INTEGER NOT NULL DEFAULT 0,allowance_tokens INTEGER NOT NULL DEFAULT 1000000,
 allowance_messages INTEGER NOT NULL DEFAULT 40000,allowance_processing INTEGER NOT NULL DEFAULT 40000,
 used_tokens INTEGER NOT NULL DEFAULT 0,used_messages INTEGER NOT NULL DEFAULT 0,
 used_processing INTEGER NOT NULL DEFAULT 0,last_charge_reference TEXT,
 cancel_requested_at INTEGER,billing_json TEXT NOT NULL DEFAULT '{}',quota_reset_at INTEGER NOT NULL DEFAULT 0,created_at INTEGER NOT NULL,updated_at INTEGER NOT NULL
);
 CREATE TABLE IF NOT EXISTS subscription_checkouts(
  token_hash TEXT PRIMARY KEY,owner TEXT NOT NULL,plan TEXT NOT NULL,amount_minor INTEGER NOT NULL,
  expires INTEGER NOT NULL,status TEXT NOT NULL,billing_json TEXT NOT NULL DEFAULT '{}',created_at INTEGER NOT NULL
 );
 CREATE TABLE IF NOT EXISTS subscription_prepaids(
  prepaid_id TEXT PRIMARY KEY,subscription_id TEXT NOT NULL,amount_minor INTEGER NOT NULL,
  period_start INTEGER NOT NULL,period_end INTEGER NOT NULL,status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at INTEGER NOT NULL
 );""");cols={r[1] for r in c.execute("PRAGMA table_info(cards)").fetchall()}
 if "pan_cipher" not in cols:c.execute("ALTER TABLE cards ADD COLUMN pan_cipher TEXT")
 subscription_cols={r[1] for r in c.execute("PRAGMA table_info(subscriptions)").fetchall()}
 if "billing_json" not in subscription_cols:c.execute("ALTER TABLE subscriptions ADD COLUMN billing_json TEXT NOT NULL DEFAULT '{}'")
 if "quota_reset_at" not in subscription_cols:c.execute("ALTER TABLE subscriptions ADD COLUMN quota_reset_at INTEGER NOT NULL DEFAULT 0")
 checkout_cols={r[1] for r in c.execute("PRAGMA table_info(subscription_checkouts)").fetchall()}
 if "billing_json" not in checkout_cols:c.execute("ALTER TABLE subscription_checkouts ADD COLUMN billing_json TEXT NOT NULL DEFAULT '{}'")
 c.commit();return c
def issue_domain_handoff(owner,target_host):
 token=secrets.token_urlsafe(36);digest=hashlib.sha256(token.encode()).hexdigest();now=int(time.time())
 c=db();c.execute("INSERT INTO domain_handoffs(token_hash,owner,target_host,expires,consumed) VALUES(?,?,?,?,0)",(digest,owner,target_host,now+180));commit(c);c.close()
 return token
def consume_domain_handoff(token,target_host):
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",str(token or "")):return None
 digest=hashlib.sha256(token.encode()).hexdigest();now=int(time.time());c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT owner FROM domain_handoffs WHERE token_hash=? AND target_host=? AND expires>? AND consumed=0",(digest,target_host,now)).fetchone()
  if not row:c.rollback();return None
  c.execute("UPDATE domain_handoffs SET consumed=1 WHERE token_hash=? AND consumed=0",(digest,))
  if c.total_changes<1:c.rollback();return None
  commit(c);return str(row["owner"])
 finally:c.close()
def dashboard_origin():
 try:
  name=Path("runtime/dashboard-fqdn.txt").read_text(encoding="utf-8").strip().lower()
  if re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.dashboard\.umn\.internal",name):return "https://"+name+":8443"
 except Exception:pass
 return "https://dashboard.umn.internal:8443"
@bp.before_app_request
def financial_domain_session_router():
 host=request.host.split(":",1)[0].lower()
 if host not in {"shop.umn.internal","checkout.api.umn.internal"}:return None
 if host=="shop.umn.internal" and request.path in {"/api/login","/api/login/2fa/complete"}:return None
 credit_open = re.fullmatch(r"/ai-credits/open/([A-Za-z0-9_-]{32,64})", request.path)
 if host=="shop.umn.internal" and credit_open:
  token=credit_open.group(1)
  try:
   handoff_data,handoff_status=admin_finance_call("GET","",action="/ai-credits/handoff/"+token)
   if handoff_status>=400:return err(str(handoff_data.get("error") or "AI credit checkout handoff failed."),handoff_status)
   owner=str(handoff_data.get("owner") or "").strip()
   if not owner:return err("AI credit checkout Owner identity is missing.",403)
   current_owner=str(session.get("username") or "").strip()
   # The Hosting Owner session may use the legacy literal "owner" alias,
   # while the signed AI-credit order is bound to the canonical UMN login.
   # Resolve the alias exactly as who() does before enforcing ownership.
   if current_owner=="owner":current_owner=str(os.environ.get("UMN_ACCOUNT_LOGIN") or current_owner).strip()
   if current_owner and not hmac.compare_digest(current_owner,owner):return err("Comanda de credite aparține altui cont UMN.",403)
   session.clear();session["username"]=owner;session["owner_2fa_verified"]=True;session["umn_finance_owner_handoff_verified"]=owner;session["umn_finance_owner_handoff_expires"]=int(time.time())+900;session["csrf"]=secrets.token_urlsafe(32);session.permanent=True
   handoff=issue_domain_handoff(owner,"checkout.api.umn.internal")
   return redirect("https://checkout.api.umn.internal/account/buy/ai-credits/"+token+"?handoff="+handoff,code=303)
  except Exception as exc:return err("Nu am putut deschide checkout-ul AI: "+str(exc)[:300],502)
 token=request.args.get("handoff","")
 if token and host=="shop.umn.internal" and request.path=="/shop":
  clean_args={k:v for k,v in request.args.items() if k!="handoff"}
  return redirect("/shop"+("?"+urlencode(clean_args) if clean_args else ""),code=303)
 if token:
  owner=consume_domain_handoff(token,host)
  if not owner:return err("Linkul securizat UMN a expirat sau a fost deja folosit. Deschide din nou serviciul din Dashboard.",403)
  # This one-time handoff is issued only from an authenticated Owner route.
  # Preserve that already-verified Owner session; finance operations still
  # require their separate, short-lived finance reauthentication.
  session.clear();session["username"]=owner;session["owner_2fa_verified"]=True;session["umn_finance_owner_handoff_verified"]=owner;session["umn_finance_owner_handoff_expires"]=int(time.time())+900;session["csrf"]=secrets.token_urlsafe(32);session.permanent=True
  return redirect(request.path,code=303)
 if host=="shop.umn.internal" and request.path=="/":return redirect("/shop",code=302)
 owner=str(session.get("username") or "").strip()
 if (owner and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",owner) and session.get("owner_2fa_verified") is True):
  session["umn_finance_owner_handoff_verified"]=owner
  session["umn_finance_owner_handoff_expires"]=int(time.time())+900
  if not session.get("csrf"):session["csrf"]=secrets.token_urlsafe(32)
  session.permanent=True
 if not session.get("username"):
  # API/fetch callers must always receive JSON, never a redirected HTML page.
  # The old Shop redirect made fetch(...).json() fail with "Unexpected token <".
  if request.path.startswith("/api/") or request.is_json or request.headers.get("Accept","").lower().find("application/json")>=0:
   return err("Sesiunea UMN pentru Shop/Checkout lipsește sau a expirat. Deschide din nou Shop din Dashboard.",401)
  if host=="shop.umn.internal" and request.path=="/shop":return None
  if host=="shop.umn.internal":return redirect("/shop",code=302)
  return err("Checkout-ul necesită o sesiune UMN validă. Redeschide comanda din UMN Shop.",401)
 return None

@bp.before_app_request
def finance_owner_session_guard():
 path=request.path
 # Product discovery stays public; all account, bank, order and checkout
 # mutations require a real Owner session with the configured 2FA policy.
 if request.method=="GET" and path=="/shop":return None
 bank_api=(path in {"/api/bank/overview","/api/bank/create","/api/bank/cards"}
           or bool(re.fullmatch(r"/api/bank/cards/[^/]+/(?:reveal|block)",path)))
 checkout_api=(bool(re.fullmatch(r"/checkout/payment/session/[A-Za-z0-9_-]{32,64}",path))
               or bool(re.fullmatch(r"/api/checkout/payment/[A-Za-z0-9_-]{32,64}",path))
               or bool(re.fullmatch(r"/account/buy/ai-credits/[A-Za-z0-9_-]{32,64}",path))
               or bool(re.fullmatch(r"/api/account/buy/ai-credits/[A-Za-z0-9_-]{32,64}",path)))
 card_share_api=bool(re.fullmatch(r"/api/bank/cards/[^/]+/share",path))
 protected=(path=="/bank" or bank_api or card_share_api or path=="/shop/open"
            or path=="/api/shop/orders" or checkout_api)
 if not protected:return None
 owner=str(session.get("username") or "").strip()
 if not owner:
  return redirect("/login") if path=="/bank" else err("Owner session required.",401)
 validator=current_app.config.get("UMN_FINANCE_OWNER_SESSION_VALID")
 if current_app.testing and not callable(validator):
  return None
 if not callable(validator) or not validator(owner):
  if path=="/bank":return redirect("/login")
  return err("Sesiunea Owner nu este verificată. Autentifică-te din nou prin UMN Auth.",401)
 return None

def who():
 x=str(session.get("username") or "").strip()
 if x=="owner":x=str(os.environ.get("UMN_ACCOUNT_LOGIN") or x).strip()
 return x if x and len(x)<=128 else None
_CARD_SECRET_CACHE=None
def secret():
 global _CARD_SECRET_CACHE
 configured=os.environ.get("UMN_BANK_CARD_SECRET")
 if configured and len(configured)>=32:return configured.encode()
 if current_app.testing:
  return hashlib.sha256(str(current_app.secret_key or "UMN-FINANCE-TEST-KEY").encode()).digest()
 if _CARD_SECRET_CACHE is None:
  data,status=admin_finance_call("GET",str(session.get("username") or ""),action="/card-key")
  if status>=400:
   reason=str(data.get("error") or "unknown_admin_error")
   if status==403:
    raise RuntimeError("Admin a respins identitatea runnerului UMN (HTTP 403: "+reason+"). Verifică înregistrarea Tailscale a instanței.")
   if reason=="persistent_encryption_root_unavailable":
    raise RuntimeError("Admin nu are cheia-rădăcină persistentă UMN configurată.")
   if reason=="legacy_card_key_recovery_secret_unavailable":
    raise RuntimeError("Cheia cardurilor UMN necesită secretul de recuperare istoric pentru migrare.")
   if reason=="stored_finance_card_key_unreadable_or_persistence_failed":
    raise RuntimeError("Admin nu poate decripta sau persista cheia cardurilor UMN; datele existente au fost păstrate.")
   raise RuntimeError("Admin Finance key request failed (HTTP "+str(status)+": "+reason+").")
  try:_CARD_SECRET_CACHE=bytes.fromhex(str(data["key"]))
  except Exception:raise RuntimeError("Admin a returnat o cheie de criptare invalidă.")
  if len(_CARD_SECRET_CACHE)!=32:raise RuntimeError("Cheia de criptare UMN are o lungime invalidă.")
 return _CARD_SECRET_CACHE

def mac(x):return hmac.new(secret(),x.encode(),hashlib.sha256).hexdigest()
def csrf():
 a=str(session.get("csrf") or "");b=str(request.headers.get("X-CSRF-Token") or (request.get_json(silent=True) or {}).get("csrf") or "")
 return bool(a) and hmac.compare_digest(a,b)
def admin_finance_call(method,owner,payload=None,action=""):
 internal=current_app.config.get("UMN_FINANCE_ADMIN_CALL")
 if callable(internal):return internal(method,owner,payload,action)
 ip=str(os.environ.get("UMN_ADMIN_TAILSCALE_IP") or "").strip()
 iid=str(os.environ.get("UMN_INSTANCE_ID") or "").strip()
 if not re.fullmatch(r"100\.(?:6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.(?:[0-9]{1,3})\.(?:[0-9]{1,3})",ip) or not re.fullmatch(r"umn-[A-Za-z0-9-]{1,100}",iid):
  raise RuntimeError("Conexiunea privată către UMN Admin nu este configurată.")
 url=f"http://{ip}:8787/api/v1/finance/{iid}"+str(action or "")
 response=_admin_http_request(method,url,params={"owner":owner} if method=="GET" else None,payload=payload,timeout=(2,90))
 try:data=response.json()
 except Exception:raise RuntimeError("UMN Admin a returnat un răspuns financiar invalid.")
 return data,response.status_code
def err(s,n=400):return jsonify(ok=False,error=s),n
def card_share_authorized(c,card,spender):
 if str(card["owner"])==str(spender):return True
 return bool(c.execute("SELECT 1 FROM card_shares WHERE card_id=? AND owner=? AND grantee=? AND status='ACTIVE'",(card["card_id"],card["owner"],spender)).fetchone())
def account(c,u):
 r=c.execute("SELECT * FROM accounts WHERE owner=?",(u,)).fetchone()
 if r:return r
 c.execute("INSERT INTO accounts VALUES(?,?,0,?)",(u,"UMN-"+secrets.token_hex(8).upper(),int(time.time())))
 return c.execute("SELECT * FROM accounts WHERE owner=?",(u,)).fetchone()
def luhn(s):
 total=0
 for i,ch in enumerate(reversed(s)):
  n=int(ch)
  if i%2:n=n*2-9 if n*2>9 else n*2
  total+=n
 return total%10==0
def newpan(network):
 prefix="4" if network=="VISA" else str(secrets.randbelow(5)+51)
 while True:
  b=prefix+"".join(str(secrets.randbelow(10)) for _ in range(15-len(prefix)))
  for d in "0123456789":
   if luhn(b+d):return b+d
def cvv_for(cid):return str(int(mac("cvv:"+cid)[:8],16)%1000).zfill(3)
def encrypt_pan(pan,cid):
 from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 key=hashlib.sha256(b"UMN-BANK-PAN-ENC"+secret()).digest();nonce=secrets.token_bytes(12)
 return (nonce+AESGCM(key).encrypt(nonce,pan.encode(),cid.encode())).hex()
def decrypt_pan(value,cid):
 from cryptography.hazmat.primitives.ciphers.aead import AESGCM
 raw=bytes.fromhex(str(value));key=hashlib.sha256(b"UMN-BANK-PAN-ENC"+secret()).digest()
 return AESGCM(key).decrypt(raw[:12],raw[12:],cid.encode()).decode()
@bp.get("/bank")
def bank_page():
 if not who():return redirect("/login")
 return render_template_string(BANK,csrf=session.get("csrf",""))
@bp.get("/api/bank/overview")
def overview():
 u=who()
 if not u:return err("Login required",401)
 c=db();i=c.execute("SELECT * FROM institutions WHERE owner=?",(u,)).fetchone();a=c.execute("SELECT account_id,balance_minor FROM accounts WHERE owner=?",(u,)).fetchone()
 cards=[dict(x) for x in c.execute("SELECT card_id,network,last4,exp_month,exp_year,holder,design,status FROM cards WHERE owner=? ORDER BY created DESC",(u,))]
 tx=[dict(x) for x in c.execute("SELECT kind,amount_minor,reference,created FROM ledger WHERE owner=? ORDER BY id DESC LIMIT 50",(u,))]
 c.close()
 if not i:
  return jsonify(ok=True,institution=None,account=None,cards=[],transactions=[],currency="RON",mode="UMN_INTERNAL_SIMULATION",balance_authority="DASHBIRD_ADMIN")
 account_data=dict(a) if a else None
 try:
  central,status=admin_finance_call("GET",u)
  if status>=400:raise RuntimeError(str(central.get("error","UMN Admin Finance indisponibil.")))
  if account_data:account_data["balance_minor"]=int(central.get("balance_minor",0))
  for item in cards:
   registered,register_status=admin_finance_call("POST",u,{"owner":u,"card_id":item["card_id"]},"/cards/register")
   if register_status>=400:raise RuntimeError(str(registered.get("error","Cardul nu poate fi sincronizat cu Admin Finance.")))
  card_data,card_status=admin_finance_call("GET",u,action="/cards")
  if card_status>=400:raise RuntimeError(str(card_data.get("error","Soldurile cardurilor nu sunt disponibile.")))
  card_balances={str(item.get("card_id")):int(item.get("balance_minor",0)) for item in card_data.get("cards",[]) if isinstance(item,dict)}
  for item in cards:item["balance_minor"]=card_balances.get(item["card_id"],0)
  finance_error=None
 except Exception as exc:
  finance_error="Soldul central nu este disponibil momentan: "+str(exc)
  if account_data:account_data["balance_minor"]=None
 return jsonify(ok=True,institution=dict(i),account=account_data,cards=cards,transactions=tx,currency="RON",mode="UMN_INTERNAL_SIMULATION",balance_authority="DASHBIRD_ADMIN",finance_error=finance_error)
@bp.post("/api/bank/create")
def create_bank():
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {};f={k:str(d.get(k) or "").strip() for k in ("name","legal_name","description","country","website","contact_email")}
 if not 3<=len(f["name"])<=64 or not 3<=len(f["legal_name"])<=120 or len(f["description"])>500 or len(f["country"])<2:return err("Verifică numele, denumirea juridică, țara și descrierea.")
 if f["website"] and not re.fullmatch(r"https://[A-Za-z0-9.-]+(?:/[^ ]*)?",f["website"]):return err("Website-ul trebuie să folosească HTTPS.")
 if f["contact_email"] and not re.fullmatch(r"[^@\s]{1,64}@[^@\s]{1,190}",f["contact_email"]):return err("E-mail invalid.")
 c=db()
 if c.execute("SELECT 1 FROM institutions WHERE owner=?",(u,)).fetchone():c.close();return err("Poți înființa o singură bancă UMN.",409)
 bid="UMN-BANK-"+secrets.token_hex(7).upper();now=int(time.time())
 try:
  c.execute("BEGIN IMMEDIATE");c.execute("INSERT INTO institutions VALUES(?,?,?,?,?,?,?,?,?,?)",(u,bid,f["name"],f["legal_name"],f["description"],f["country"],"RON",f["website"],f["contact_email"],now));account(c,u);commit(c)
 except sqlite3.IntegrityError:c.rollback();c.close();return err("Banca există deja.",409)
 c.close();return jsonify(ok=True,bank_id=bid,status="ACTIVE",message="Banca UMN a fost înființată. Sold inițial: 0 RON."),201
@bp.post("/api/bank/cards")
def create_card():
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {};net=str(d.get("network") or "").upper();holder=str(d.get("holder") or "").strip()[:80];design=d.get("design") if isinstance(d.get("design"),dict) else {}
 color=str(design.get("color") or "#14243a");label=re.sub(r"[^A-Za-z0-9 ._'-]","",str(design.get("text") or ""))[:24];extras=design.get("extras") if isinstance(design.get("extras"),list) else [];extras=[x for x in extras if x in {"contactless","online","notifications","spending_alerts"}]
 if net not in ("VISA","MASTERCARD") or not 2<=len(holder)<=80 or not re.fullmatch(r"#[0-9a-fA-F]{6}",color):return err("Verifică rețeaua, titularul și designul.")
 c=db()
 if not c.execute("SELECT 1 FROM institutions WHERE owner=?",(u,)).fetchone():c.close();return err("Înființează banca înainte de emiterea cardurilor.",409)
 cid="UMN-CARD-"+secrets.token_hex(9).upper();pan=newpan(net);cvv=cvv_for(cid);now=int(time.time());dt=datetime.now(timezone.utc);m=dt.month;y=dt.year+4
 c.execute("INSERT INTO cards(card_id,owner,network,pan_digest,last4,exp_month,exp_year,cvv_digest,holder,design,status,created,pan_cipher) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",(cid,u,net,mac(pan),pan[-4:],m,y,mac(cid+":"+cvv),holder,json.dumps({"color":color,"text":label,"extras":extras}),"ACTIVE",now,encrypt_pan(pan,cid)))
 try:
  registered,register_status=admin_finance_call("POST",u,{"owner":u,"card_id":cid},"/cards/register")
  if register_status>=400:raise RuntimeError(str(registered.get("error","Cardul nu a putut fi înregistrat în Admin Finance.")))
 except Exception as exc:
  c.rollback();c.close();return err("Admin Finance nu a putut inițializa soldul zero al cardului: "+str(exc),503)
 c.execute("INSERT INTO ledger(owner,kind,amount_minor,reference,metadata,created) VALUES(?,?,?,?,?,?)",(u,"CARD_ISSUED",0,cid,json.dumps({"network":net,"last4":pan[-4:]}),now));commit(c);c.close()
 return jsonify(ok=True,card={"id":cid,"network":net,"number":"•••• •••• •••• "+pan[-4:],"last4":pan[-4:],"holder":holder,"status":"ACTIVE","cvv":"•••","notice":"Card virtual intern UMN; datele complete sunt disponibile numai după reautentificare UMN Auth."}),201
@bp.post("/api/bank/cards/<cid>/reveal")
def reveal_card(cid):
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {}
 now_auth=int(time.time())
 if int(session.get("owner_finance_reauth_until") or 0)<now_auth:
  if int(session.get("owner_finance_password_allowed_until") or 0)<now_auth:
   return err("reauth_required",401)
  reauth=current_app.config.get("UMN_FINANCE_REAUTH")
  if not callable(reauth) or not reauth(d):return err("Parola Owner nu este corectă.",401)
  session.pop("owner_finance_password_allowed_until",None)
  session["owner_finance_reauth_until"]=now_auth+300
 c=db();r=c.execute("SELECT * FROM cards WHERE card_id=? AND owner=? AND status='ACTIVE'",(cid,u)).fetchone();c.close()
 if not r:return err("Card inexistent sau blocat.",404)
 if (r["exp_year"],r["exp_month"])<(datetime.now(timezone.utc).year,datetime.now(timezone.utc).month):return err("Card expirat.",410)
 try:pan=decrypt_pan(r["pan_cipher"],cid)
 except Exception:return err("Datele criptate ale cardului nu pot fi recuperate.",503)
 return jsonify(ok=True,card={"id":cid,"network":r["network"],"number":pan,"expiry_month":r["exp_month"],"expiry_year":r["exp_year"],"holder":r["holder"],"cvv":cvv_for(cid),"status":r["status"]})

@bp.post("/api/bank/cards/<cid>/block")
def block(cid):
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 c=db();r=c.execute("UPDATE cards SET status='BLOCKED' WHERE card_id=? AND owner=? AND status='ACTIVE'",(cid,u))
 if r.rowcount:
  c.execute("UPDATE card_shares SET status='REVOKED' WHERE card_id=? AND owner=?",(cid,u))
  c.execute("INSERT INTO ledger(owner,kind,amount_minor,reference,metadata,created) VALUES(?,?,?,?,?,?)",(u,"CARD_BLOCKED",0,"BLOCK-"+cid,"{}",int(time.time())))
 commit(c);c.close();return (jsonify(ok=True,status="BLOCKED") if r.rowcount else err("Card inexistent sau deja blocat.",404))
@bp.post("/api/bank/cards/<cid>/share")
def share_card(cid):
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {};grantee=str(d.get("username") or "").strip();enabled=d.get("enabled",True)
 if not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",grantee) or grantee==u or not isinstance(enabled,bool):return err("Introdu un utilizator UMN valid, diferit de titular.")
 c=db();card=c.execute("SELECT card_id FROM cards WHERE card_id=? AND owner=? AND status='ACTIVE'",(cid,u)).fetchone()
 if not card:c.close();return err("Card inexistent sau blocat.",404)
 if enabled:c.execute("INSERT INTO card_shares(card_id,owner,grantee,status,created) VALUES(?,?,?,'ACTIVE',?) ON CONFLICT(card_id,grantee) DO UPDATE SET status='ACTIVE',created=excluded.created",(cid,u,grantee,int(time.time())))
 else:c.execute("UPDATE card_shares SET status='REVOKED' WHERE card_id=? AND owner=? AND grantee=?",(cid,u,grantee))
 commit(c);c.close();return jsonify(ok=True,card_id=cid,grantee=grantee,shared=enabled)


# UMN Premium subscriptions — all charges stay inside UMN Bank.
_SUBSCRIPTION_WORKERS=set()
_SUBSCRIPTION_WORKERS_LOCK=__import__("threading").RLock()
PREMIUM_MONTHLY_MINOR=7199
PREMIUM_ANNUAL_MINOR=69110
PREMIUM_TOKENS=1000000
PREMIUM_MESSAGES=40000
PREMIUM_PROCESSING=40000

def _subscription_public(row):
 if not row:return None
 d=dict(row)
 for key in ("carry_tokens","carry_messages","carry_processing","allowance_tokens","allowance_messages","allowance_processing","used_tokens","used_messages","used_processing"):
  d[key]=int(d.get(key) or 0)
 d["remaining_tokens"]=max(0,d["allowance_tokens"]+d["carry_tokens"]-d["used_tokens"])
 d["remaining_messages"]=max(0,d["allowance_messages"]+d["carry_messages"]-d["used_messages"])
 d["remaining_processing"]=max(0,d["allowance_processing"]+d["carry_processing"]-d["used_processing"])
 return d

# fresh finance reauthentication checked by the payment handlers
def _subscription_reauth_ok():
 return int(session.get("owner_finance_reauth_until") or 0)>=int(time.time())

@bp.get("/api/subscriptions")
def subscription_status():
 u=who()
 if not u:return err("Owner session required.",401)
 c=db()
 row=c.execute("SELECT * FROM subscriptions WHERE owner=? AND status IN ('ACTIVE','PAST_DUE','CANCELLED') ORDER BY created_at DESC LIMIT 1",(u,)).fetchone()
 cards=[dict(x) for x in c.execute("SELECT card_id,network,last4,exp_month,exp_year,holder,status FROM cards WHERE owner=? ORDER BY created DESC",(u,)).fetchall()]
 c.close()
 return jsonify(ok=True,subscription=_subscription_public(row),cards=cards,monthly_price_minor=PREMIUM_MONTHLY_MINOR,annual_price_minor=PREMIUM_ANNUAL_MINOR,
  benefits={"tokens":PREMIUM_TOKENS,"messages":PREMIUM_MESSAGES,"processing":PREMIUM_PROCESSING,"discount_percent":40,"website_hosting_full":True})


@bp.post("/api/subscriptions/checkout")
def subscription_checkout_create():
 u=who()
 if not u:return err("Owner session required.",401)
 if not csrf():return err("CSRF validation failed.",403)
 d=request.get_json(silent=True) or {};plan=str(d.get("plan") or "").lower()
 if plan not in {"monthly","annual"}:return err("Plan Premium invalid.")
 amount=PREMIUM_MONTHLY_MINOR if plan=="monthly" else PREMIUM_ANNUAL_MINOR
 token=secrets.token_urlsafe(36);now=int(time.time());c=db()
 c.execute("INSERT INTO subscription_checkouts(token_hash,owner,plan,amount_minor,expires,status,created_at) VALUES(?,?,?,?,?,'OPEN',?)",
  (mac(token),u,plan,amount,now+900,now))
 commit(c);c.close()
 handoff=issue_domain_handoff(u,"checkout.api.umn.internal")
 return jsonify(ok=True,checkout_path="https://checkout.api.umn.internal/subscriptions/checkout/"+token+"?handoff="+handoff,expires=now+900),201

@bp.get("/subscriptions/checkout/<token>")
def subscription_checkout_page(token):
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",token):abort(404)
 u=who()
 if not u:return redirect("/login")
 c=db();row=c.execute("SELECT * FROM subscription_checkouts WHERE token_hash=? AND owner=?",(mac(token),u)).fetchone()
 cards=[dict(x) for x in c.execute("SELECT card_id,network,last4,holder,status FROM cards WHERE owner=? AND status='ACTIVE' ORDER BY created DESC",(u,)).fetchall()]
 c.close()
 if not row or row["expires"]<=int(time.time()) or row["status"]!="OPEN":abort(404)
 label="UMN Premium lunar" if row["plan"]=="monthly" else "UMN Premium anual"
 return render_template_string(PREMIUM_CHECKOUT,csrf=session.get("csrf",""),token=token,plan_label=label,price="%.2f"%(int(row["amount_minor"])/100),cards=cards)

@bp.post("/api/subscriptions/checkout/<token>/pay")
def subscription_checkout_pay(token):
 u=who()
 if not u:return err("Owner session required.",401)
 if not csrf():return err("CSRF validation failed.",403)
 if not _subscription_reauth_ok():return err("reauth_required",401)
 d=request.get_json(silent=True) or {};card_id=str(d.get("card_id") or "")
 billing=d.get("billing_address") if isinstance(d.get("billing_address"),dict) else {}
 billing={k:str(billing.get(k) or "").strip()[:160] for k in ("name","street","city","region","postal_code","country")}
 if any(not billing[k] for k in billing):return err("Datele de facturare sunt incomplete.")
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",token):return err("Checkout invalid.",404)
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  checkout=c.execute("SELECT * FROM subscription_checkouts WHERE token_hash=? AND owner=?",(mac(token),u)).fetchone()
  card=c.execute("SELECT * FROM cards WHERE card_id=? AND owner=? AND status='ACTIVE'",(card_id,u)).fetchone()
  existing=c.execute("SELECT subscription_id FROM subscriptions WHERE owner=? AND status IN ('ACTIVE','PAST_DUE')",(u,)).fetchone()
  if not checkout or checkout["status"]!="OPEN" or int(checkout["expires"])<=int(time.time()):c.rollback();return err("Checkout expirat sau deja utilizat.",409)
  if existing:c.rollback();return err("Există deja un abonament UMN Premium activ sau cu plată restantă.",409)
  if not card:c.rollback();return err("Selectează un card UMN activ emis de contul tău.",404)
  now=int(time.time());sid="UMN-PREMIUM-"+secrets.token_hex(10).upper();amount=int(checkout["amount_minor"]);ref="UMN-SHOP-SUB-"+sid
  debit,status=admin_finance_call("POST",u,{"owner":u,"card_id":card_id,"reference":ref,"amount_minor":amount},"/cards/"+card_id+"/debit")
  if status==402:c.rollback();return err("Sold insuficient pe cardul UMN selectat.",402)
  if status>=400:c.rollback();return err(str(debit.get("error") or "UMN Bank a refuzat plata."),status)
  plan=str(checkout["plan"]);period=30*86400 if plan=="monthly" else 365*86400
  c.execute("""INSERT INTO subscriptions(subscription_id,owner,plan,card_id,status,amount_minor,started_at,period_start,period_end,next_charge_at,
   carry_tokens,carry_messages,carry_processing,allowance_tokens,allowance_messages,allowance_processing,used_tokens,used_messages,used_processing,last_charge_reference,billing_json,quota_reset_at,created_at,updated_at)
   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
   (sid,u,plan,card_id,"ACTIVE",amount,now,now,now+period,now+period,0,0,0,PREMIUM_TOKENS,PREMIUM_MESSAGES,PREMIUM_PROCESSING,0,0,0,ref,json.dumps(billing),now+30*86400,now,now))
  c.execute("UPDATE subscription_checkouts SET status='PAID',billing_json=? WHERE token_hash=?",(json.dumps(billing),mac(token)))
  commit(c)
  website_entitlement=False
  try:
   synced,sync_status=admin_finance_call("POST",u,{"owner":u},"/subscription/sync-website")
   website_entitlement=sync_status<400 and synced.get("website_hosting_full") is True
  except Exception:current_app.logger.exception("UMN Premium Website Hosting entitlement sync is pending.")
  return jsonify(ok=True,subscription_id=sid,charged_minor=amount,currency="RON",website_hosting_full=website_entitlement),201
 except Exception:
  c.rollback();raise
 finally:c.close()

@bp.post("/api/subscriptions/subscribe")
def subscription_subscribe():
 u=who()
 if not u:return err("Owner session required.",401)
 if not csrf():return err("CSRF validation failed.",403)
 if not _subscription_reauth_ok():return err("reauth_required",401)
 d=request.get_json(silent=True) or {};plan=str(d.get("plan") or "").lower();card_id=str(d.get("card_id") or "")
 if plan not in {"monthly","annual"}:return err("Plan Premium invalid.")
 amount=PREMIUM_MONTHLY_MINOR if plan=="monthly" else PREMIUM_ANNUAL_MINOR
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  existing=c.execute("SELECT subscription_id FROM subscriptions WHERE owner=? AND status IN ('ACTIVE','PAST_DUE')",(u,)).fetchone()
  card=c.execute("SELECT * FROM cards WHERE card_id=? AND owner=? AND status='ACTIVE'",(card_id,u)).fetchone()
  if existing:c.rollback();return err("Există deja un abonament UMN Premium activ sau cu plată restantă.",409)
  if not card:c.rollback();return err("Selectează un card UMN activ, emis de contul tău.",404)
  now=int(time.time());sid="UMN-PREMIUM-"+secrets.token_hex(10).upper()
  ref="UMN-SHOP-SUB-"+sid
  try:
   debit,status=admin_finance_call("POST",u,{"owner":u,"card_id":card_id,"reference":ref,"amount_minor":amount},"/cards/"+card_id+"/debit")
  except Exception as exc:
   c.rollback();return err("UMN Bank nu este disponibil: "+str(exc),503)
  if status==402:c.rollback();return err("Sold insuficient pe cardul UMN selectat.",402)
  if status>=400:c.rollback();return err(str(debit.get("error") or "UMN Bank a refuzat plata."),status)
  period=30*86400 if plan=="monthly" else 365*86400
  c.execute("""INSERT INTO subscriptions(subscription_id,owner,plan,card_id,status,amount_minor,started_at,period_start,period_end,next_charge_at,
   carry_tokens,carry_messages,carry_processing,allowance_tokens,allowance_messages,allowance_processing,used_tokens,used_messages,used_processing,last_charge_reference,quota_reset_at,created_at,updated_at)
   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
   (sid,u,plan,card_id,"ACTIVE",amount,now,now,now+period,now+period,0,0,0,PREMIUM_TOKENS,PREMIUM_MESSAGES,PREMIUM_PROCESSING,0,0,0,ref,now+30*86400,now,now))
  commit(c)
  website_entitlement=False
  try:
   synced,sync_status=admin_finance_call("POST",u,{"owner":u},"/subscription/sync-website")
   website_entitlement=sync_status<400 and synced.get("website_hosting_full") is True
  except Exception:current_app.logger.exception("UMN Premium Website Hosting entitlement sync is pending.")
  row=c.execute("SELECT * FROM subscriptions WHERE subscription_id=?",(sid,)).fetchone()
  return jsonify(ok=True,subscription=_subscription_public(row),charged_minor=amount,currency="RON",website_hosting_full=website_entitlement),201
 except Exception:
  c.rollback()
  raise
 finally:c.close()

@bp.post("/api/subscriptions/cancel")
def subscription_cancel():
 u=who()
 if not u:return err("Owner session required.",401)
 if not csrf():return err("CSRF validation failed.",403)
 if not _subscription_reauth_ok():return err("reauth_required",401)
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT * FROM subscriptions WHERE owner=? AND status IN ('ACTIVE','PAST_DUE') ORDER BY created_at DESC LIMIT 1",(u,)).fetchone()
  if not row:c.rollback();return err("Nu există un abonament activ.",404)
  now=int(time.time());refund=0
  if row["plan"]=="annual":
   annual_period=365*86400
   prepaids=c.execute("SELECT amount_minor,period_start,period_end FROM subscription_prepaids WHERE subscription_id=? AND status='ACTIVE' ORDER BY period_start",(row["subscription_id"],)).fetchall()
   current_period_end=min([int(p["period_start"]) for p in prepaids if int(p["period_start"])>int(row["period_start"] or 0)]+[int(row["period_end"])])
   current_unused=min(annual_period,max(0,current_period_end-now))
   refund=(int(row["amount_minor"])*current_unused)//annual_period
   for prepaid in prepaids:
    prepaid_unused=min(annual_period,max(0,int(prepaid["period_end"])-max(now,int(prepaid["period_start"]))))
    refund+=(int(prepaid["amount_minor"])*prepaid_unused)//annual_period
   if refund:
    ref="UMN-SHOP-SUB-REFUND-"+str(row["subscription_id"])
    result,status=admin_finance_call("POST",u,{"owner":u,"reference":ref,"amount_minor":refund,"reason":"Refund UMN Premium anual pentru lunile neutilizate"},"/credit")
    if status>=400:c.rollback();return err(str(result.get("error") or "Rambursarea virtuală nu a putut fi efectuată."),status)
  c.execute("UPDATE subscriptions SET status='CANCELLED',cancel_requested_at=?,updated_at=? WHERE subscription_id=?",(now,now,row["subscription_id"]))
  try:
   revoked,revoke_status=admin_finance_call("POST",u,{"owner":u,"subscription_id":row["subscription_id"]},"/subscription/revoke-website")
   if revoke_status>=400:
    c.rollback()
    return err(str(revoked.get("error") or "Website Hosting Full nu a putut fi dezactivat în Admin."),503)
  except Exception as exc:
   c.rollback()
   return err("Website Hosting Full nu a putut fi dezactivat în Admin: "+str(exc),503)
  commit(c)
  return jsonify(ok=True,cancelled=True,virtual_refund_minor=refund,refund_currency="RON",website_hosting_full_disabled=True)
 except Exception:
  c.rollback();raise
 finally:c.close()

@bp.post("/api/subscriptions/pay-in-advance")
def subscription_pay_in_advance():
 u=who()
 if not u:return err("Owner session required.",401)
 if not csrf():return err("CSRF validation failed.",403)
 if not _subscription_reauth_ok():return err("reauth_required",401)
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT * FROM subscriptions WHERE owner=? AND status='ACTIVE' ORDER BY created_at DESC LIMIT 1",(u,)).fetchone()
  if not row:c.rollback();return err("Nu există un abonament activ.",404)
  now=int(time.time());amount=PREMIUM_MONTHLY_MINOR if row["plan"]=="monthly" else 86388;ref="UMN-SHOP-SUB-ADV-"+str(row["subscription_id"])+"-"+str(now)
  result,status=admin_finance_call("POST",u,{"owner":u,"card_id":row["card_id"],"reference":ref,"amount_minor":amount},"/cards/"+row["card_id"]+"/debit")
  if status>=400:c.rollback();return err(str(result.get("error") or "Plata în avans a eșuat."),status)
  period=30*86400 if row["plan"]=="monthly" else 365*86400
  prepaid_start=max(now,int(row["period_end"]))
  next_at=prepaid_start+period
  if row["plan"]=="annual":
   prepaid_id="UMN-PREPAID-"+secrets.token_hex(10).upper()
   c.execute("INSERT INTO subscription_prepaids(prepaid_id,subscription_id,amount_minor,period_start,period_end,status,created_at) VALUES(?,?,?,?,?,'ACTIVE',?)",
    (prepaid_id,row["subscription_id"],amount,prepaid_start,next_at,now))
  c.execute("UPDATE subscriptions SET next_charge_at=?,period_end=?,last_charge_reference=?,updated_at=? WHERE subscription_id=?",
   (next_at,next_at,ref,now,row["subscription_id"]))
  commit(c)
  return jsonify(ok=True,paid_minor=amount,next_charge_at=next_at)
 except Exception:
  c.rollback();raise
 finally:c.close()

@bp.post("/api/subscriptions/consume")
def subscription_consume():
 u=who()
 if not u:return err("Owner session required.",401)
 d=request.get_json(silent=True) or {}
 try:
  tokens=max(0,min(100000000,int(d.get("tokens",0) or 0)))
  messages=max(0,min(1000000,int(d.get("messages",0) or 0)))
  processing=max(0,min(100000000,int(d.get("processing",0) or 0)))
 except (TypeError,ValueError):return err("Contoare de consum invalide.")
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT * FROM subscriptions WHERE owner=? AND status='ACTIVE'",(u,)).fetchone()
  if not row:c.rollback();return jsonify(ok=True,covered=False)
  if (int(row["used_tokens"])+tokens>int(row["allowance_tokens"])+int(row["carry_tokens"])
      or int(row["used_messages"])+messages>int(row["allowance_messages"])+int(row["carry_messages"])
      or int(row["used_processing"])+processing>int(row["allowance_processing"])+int(row["carry_processing"])):
   c.rollback();return jsonify(ok=True,covered=False,exhausted=True)
  c.execute("UPDATE subscriptions SET used_tokens=used_tokens+?,used_messages=used_messages+?,used_processing=used_processing+?,updated_at=? WHERE subscription_id=?",
   (tokens,messages,processing,int(time.time()),row["subscription_id"]))
  commit(c)
  return jsonify(ok=True,covered=True,remaining_tokens=int(row["allowance_tokens"])+int(row["carry_tokens"])-int(row["used_tokens"])-tokens,
   remaining_messages=int(row["allowance_messages"])+int(row["carry_messages"])-int(row["used_messages"])-messages,
   remaining_processing=int(row["allowance_processing"])+int(row["carry_processing"])-int(row["used_processing"])-processing)
 except Exception:
  c.rollback();raise
 finally:c.close()

def _renew_premium_once():
 c=db();now=int(time.time())
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT * FROM subscriptions WHERE status IN ('ACTIVE','PAST_DUE') AND next_charge_at<=? ORDER BY next_charge_at LIMIT 1",(now,)).fetchone()
  if not row:c.rollback();return False
  c.execute("UPDATE subscriptions SET status='PROCESSING',updated_at=? WHERE subscription_id=? AND status IN ('ACTIVE','PAST_DUE')",(now,row["subscription_id"]))
  if c.total_changes<1:c.rollback();return True
  commit(c)
  ref="UMN-SHOP-SUB-RENEW-"+str(row["subscription_id"])+"-"+str(int(row["next_charge_at"]))
  renewal_amount=PREMIUM_MONTHLY_MINOR if row["plan"]=="monthly" else 86388
  c_card=c.execute("SELECT status,exp_month,exp_year FROM cards WHERE card_id=? AND owner=?",(row["card_id"],row["owner"])).fetchone()
  card_valid=bool(c_card and c_card["status"]=="ACTIVE" and (int(c_card["exp_year"]),int(c_card["exp_month"])) >= (datetime.now(timezone.utc).year,datetime.now(timezone.utc).month))
  try:
   if not card_valid:
    result,status={"error":"Card UMN expirat sau blocat."},402
   else:
    result,status=admin_finance_call("POST",row["owner"],{"owner":row["owner"],"card_id":row["card_id"],"reference":ref,"amount_minor":renewal_amount},"/cards/"+row["card_id"]+"/debit")
  except Exception as exc:result={"error":str(exc)};status=503
  c.execute("BEGIN IMMEDIATE")
  if status>=400:
   c.execute("UPDATE subscriptions SET status='PAST_DUE',next_charge_at=?,updated_at=? WHERE subscription_id=?",(now+86400,now,row["subscription_id"]))
   try:
    notice_id="UMN-ORDER-"+secrets.token_hex(10).upper()
    admin_finance_call("POST",row["owner"],{"owner":row["owner"],"order_id":notice_id,"invoice":row["subscription_id"],"plan":"UMN Premium","months":1,"features":["Premium renewal"],"amount_minor":renewal_amount,"reason":str(result.get("error") or "Reînnoirea UMN Premium a fost refuzată.")},"/notify")
   except Exception:current_app.logger.exception("UMN Premium renewal failure notice could not be delivered.")
  else:
   period=30*86400 if row["plan"]=="monthly" else 365*86400
   carry_t=max(0,int(row["allowance_tokens"])+int(row["carry_tokens"])-int(row["used_tokens"]))
   carry_m=max(0,int(row["allowance_messages"])+int(row["carry_messages"])-int(row["used_messages"]))
   carry_p=max(0,int(row["allowance_processing"])+int(row["carry_processing"])-int(row["used_processing"]))
   next_at=max(now,int(row["next_charge_at"]))+period
   next_quota_reset=(int(row["quota_reset_at"]) if int(row["quota_reset_at"] or 0)>now else now+30*86400)
   c.execute("""UPDATE subscriptions SET status='ACTIVE',amount_minor=?,period_start=?,period_end=?,next_charge_at=?,quota_reset_at=?,
    carry_tokens=?,carry_messages=?,carry_processing=?,used_tokens=0,used_messages=0,used_processing=0,
    last_charge_reference=?,updated_at=? WHERE subscription_id=?""",
    (renewal_amount,now,next_at,next_at,next_quota_reset,carry_t,carry_m,carry_p,ref,now,row["subscription_id"]))
  commit(c)
  if status<400:
   try:admin_finance_call("POST",row["owner"],{"owner":row["owner"]},"/subscription/sync-website")
   except Exception:current_app.logger.exception("UMN Premium Website Hosting renewal sync is pending.")
  return True
 except Exception:
  c.rollback();raise
 finally:c.close()

def _roll_premium_quota_once():
 c=db();now=int(time.time())
 try:
  c.execute("BEGIN IMMEDIATE")
  row=c.execute("SELECT * FROM subscriptions WHERE status='ACTIVE' AND quota_reset_at<=? AND next_charge_at>? ORDER BY quota_reset_at LIMIT 1",(now,now)).fetchone()
  if not row:c.rollback();return False
  carry_t=max(0,int(row["allowance_tokens"])+int(row["carry_tokens"])-int(row["used_tokens"]))
  carry_m=max(0,int(row["allowance_messages"])+int(row["carry_messages"])-int(row["used_messages"]))
  carry_p=max(0,int(row["allowance_processing"])+int(row["carry_processing"])-int(row["used_processing"]))
  old_reset=int(row["quota_reset_at"] or 0)
  next_reset=(old_reset+30*86400) if old_reset>0 else (now+30*86400)
  c.execute("""UPDATE subscriptions SET carry_tokens=?,carry_messages=?,carry_processing=?,
   used_tokens=0,used_messages=0,used_processing=0,quota_reset_at=?,updated_at=? WHERE subscription_id=?""",
   (carry_t,carry_m,carry_p,next_reset,now,row["subscription_id"]))
  commit(c)
  return True
 except Exception:
  c.rollback();raise
 finally:c.close()


def _subscription_worker(app):
 import time as _time
 while app.config.get("UMN_FINANCE_DB_READY") is not True:
  _time.sleep(10)
 while True:
  try:
   with app.app_context():
    for _ in range(10):
     rolled=_roll_premium_quota_once()
     renewed=_renew_premium_once()
     if not rolled and not renewed:break
  except Exception:app.logger.exception("UMN Premium recurring billing cycle failed.")
  _time.sleep(60)

@bp.record_once
def _start_subscription_worker(state):
 app=state.app
 if app.testing or "UMN_FINANCE_DB_READY" not in app.config:return
 key=id(app)
 with _SUBSCRIPTION_WORKERS_LOCK:
  if key in _SUBSCRIPTION_WORKERS:return
  _SUBSCRIPTION_WORKERS.add(key)
  __import__("threading").Thread(target=_subscription_worker,args=(app,),daemon=True,name="umn-premium-renewals").start()


@bp.get("/shop/open")
def open_shop_domain():
 return redirect("https://shop.umn.internal/shop",code=302)

@bp.get("/shop")
def shop_page():
 # Product discovery is public; creating an order still requires an Owner session.
 return render_template_string(SHOP,csrf=session.get("csrf",""),features=list(FEATURES.items()),username=str(session.get("username") or ""))
@bp.post("/api/shop/orders")
def order():
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {};p=str(d.get("plan") or "").upper();m=d.get("months");fs=d.get("features") or []
 if p not in ("FULL","CUSTOM") or isinstance(m,bool) or not isinstance(m,int) or not 1<=m<=24:return err("Plan sau durată invalidă.")
 if not isinstance(fs,list) or len(set(fs))!=len(fs) or any(x not in FEATURES for x in fs):return err("Funcții Custom invalide.")
 if p=="FULL" and fs:return err("FULL include pachetul complet.")
 if p=="CUSTOM" and not fs:return err("Alege cel puțin o funcție Custom.")
 base_amount=(3000 if p=="FULL" else 1000+500*len(fs))*m;oid="UMN-ORDER-"+secrets.token_hex(10).upper();inv="UMN-INV-"+secrets.token_hex(9).upper();token=secrets.token_urlsafe(36);now=int(time.time());c=db();premium=c.execute("SELECT 1 FROM subscriptions WHERE owner=? AND status='ACTIVE' AND period_end>?",(u,now)).fetchone();amount=(base_amount*60+50)//100 if premium else base_amount
 c.execute("INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?,?)",(oid,u,p,m,json.dumps(fs),amount,"PENDING",inv,now,None));c.execute("INSERT INTO checkout VALUES(?,?,?,?,?)",(mac(token),oid,u,now+900,"OPEN"));commit(c);c.close()
 handoff=issue_domain_handoff(u,"checkout.api.umn.internal")
 checkout_path="https://checkout.api.umn.internal/checkout/payment/session/"+token+"?handoff="+handoff
 return jsonify(ok=True,order_id=oid,invoice=inv,amount_minor=amount,currency="RON",checkout_path=checkout_path,expires=now+900),201
@bp.get("/checkout/payment/session/<token>")
def checkout(token):
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",token):abort(404)
 u=who()
 if not u:return redirect("/login")
 c=db();r=c.execute("SELECT o.*,s.expires,s.status AS session_status FROM checkout s JOIN orders o ON o.order_id=s.order_id WHERE s.token_hash=? AND s.owner=?",(mac(token),u)).fetchone();c.close()
 if not r or r["expires"]<=int(time.time()) or r["session_status"]!="OPEN":abort(404)
 if request.args.get("process")=="1":
  return render_template_string(PROCESSING_CONTINUE,csrf=session.get("csrf",""),token=token)
 return render_template_string(CHECKOUT,csrf=session.get("csrf",""),token=token,order=dict(r),reauth_required=int(session.get("owner_finance_reauth_until") or 0)<int(time.time()))
@bp.post("/api/checkout/payment/<token>")
def pay(token):
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 d=request.get_json(silent=True) or {}
 now_auth=int(time.time())
 if int(session.get("owner_finance_reauth_until") or 0)<now_auth:
  if int(session.get("owner_finance_password_allowed_until") or 0)<now_auth:
   return err("reauth_required",401)
  reauth=current_app.config.get("UMN_FINANCE_REAUTH")
  if not callable(reauth) or not reauth(d):return err("Parola Owner nu este corectă.",401)
  session.pop("owner_finance_password_allowed_until",None)
  session["owner_finance_reauth_until"]=now_auth+300
 pan=re.sub(r"\s+","",str(d.get("number") or ""));cvv=str(d.get("cvv") or "")
 try:m=int(d.get("month"));y=int(d.get("year"));y=y+2000 if y<100 else y
 except (TypeError,ValueError):m=0;y=0
 c=db()
 try:
  c.execute("BEGIN IMMEDIATE");s=c.execute("SELECT s.*,o.plan,o.months,o.features,o.amount_minor,o.invoice,o.status AS order_status FROM checkout s JOIN orders o ON o.order_id=s.order_id WHERE s.token_hash=? AND s.owner=?",(mac(token),u)).fetchone()
  if not s or s["expires"]<=int(time.time()) or s["status"]!="OPEN" or s["order_status"]!="PENDING":c.rollback();return err("Sesiune expirată sau deja utilizată.",409)
  if not re.fullmatch(r"\d{16}",pan) or not luhn(pan) or not re.fullmatch(r"\d{3}",cvv) or not 1<=m<=12:
   c.execute("UPDATE orders SET status='DECLINED' WHERE order_id=?",(s["order_id"],));c.execute("UPDATE checkout SET status='DECLINED' WHERE token_hash=?",(mac(token),));commit(c)
   try:admin_finance_call("POST",u,{"owner":u,"order_id":s["order_id"],"invoice":s["invoice"],"plan":s["plan"],"months":int(s["months"]),"features":json.loads(s["features"]),"amount_minor":int(s["amount_minor"]),"reason":"Datele cardului sunt incorecte."},"/notify")
   except Exception:current_app.logger.exception("UMN Shop malformed-card decline notification could not be delivered.")
   return err("Datele cardului sunt incorecte.",402)
  card=c.execute("SELECT * FROM cards WHERE pan_digest=?",(mac(pan),)).fetchone();now=int(time.time())
  if not card or card["status"]!="ACTIVE" or card["exp_month"]!=m or card["exp_year"]!=y or card["cvv_digest"]!=mac(card["card_id"]+":"+cvv) or (y,m)<(datetime.now(timezone.utc).year,datetime.now(timezone.utc).month):
   c.execute("UPDATE orders SET status='DECLINED' WHERE order_id=?",(s["order_id"],));c.execute("UPDATE checkout SET status='DECLINED' WHERE token_hash=?",(mac(token),));commit(c)
   try:admin_finance_call("POST",u,{"owner":u,"order_id":s["order_id"],"invoice":s["invoice"],"plan":s["plan"],"months":int(s["months"]),"features":json.loads(s["features"]),"amount_minor":int(s["amount_minor"]),"reason":"Card invalid, expirat sau blocat."},"/notify")
   except Exception:current_app.logger.exception("UMN Shop decline notification could not be delivered.")
   return err("Card invalid, expirat sau blocat.",402)
  if not card_share_authorized(c,card,u):c.rollback();return err("Cardul aparține altui utilizator. Titularul trebuie să îl partajeze cu contul tău UMN înainte de plată.",403)
  card_owner=str(card["owner"])
  ref="UMN-SHOP-"+s["order_id"]
  central,status=admin_finance_call("POST",card_owner,{"owner":card_owner,"card_id":card["card_id"],"reference":ref,"amount_minor":int(s["amount_minor"])},"/cards/"+card["card_id"]+"/debit")
  if status==402:
   c.execute("UPDATE orders SET status='DECLINED' WHERE order_id=?",(s["order_id"],));c.execute("UPDATE checkout SET status='DECLINED' WHERE token_hash=?",(mac(token),));commit(c)
   try:admin_finance_call("POST",u,{"owner":u,"order_id":s["order_id"],"invoice":s["invoice"],"plan":s["plan"],"months":int(s["months"]),"features":json.loads(s["features"]),"amount_minor":int(s["amount_minor"]),"reason":"Sold insuficient."},"/notify")
   except Exception:current_app.logger.exception("UMN Shop decline notification could not be delivered.")
   return err("Sold insuficient.",402)
  if status>=400:c.rollback();return err("UMN Admin Finance indisponibil; plata nu a fost executată.",503)
  fulfillment,fstatus=admin_finance_call("POST",u,{"owner":u,"order_id":s["order_id"],"invoice":s["invoice"],"plan":s["plan"],"months":int(s["months"]),"features":json.loads(s["features"]),"amount_minor":int(s["amount_minor"])},"/fulfill")
  if fstatus>=400:c.rollback();return err("payment_recorded_license_delivery_pending",503)
  lid=str(fulfillment["license_id"]);exp=int(fulfillment["expires"])
  c.execute("UPDATE accounts SET balance_minor=? WHERE owner=?",(int(central.get("balance_minor",0)),card_owner));c.execute("INSERT INTO ledger(owner,kind,amount_minor,reference,metadata,created) VALUES(?,?,?,?,?,?)",(u,"SHOP_PAYMENT",-s["amount_minor"],ref,json.dumps({"order_id":s["order_id"],"invoice":s["invoice"],"admin_authority":True}),now))
  c.execute("INSERT INTO licenses VALUES(?,?,?,?,?,?,?,?)",(lid,u,s["order_id"],s["plan"],s["features"],now,exp,"ACTIVE"));c.execute("UPDATE orders SET status='PAID',paid_at=? WHERE order_id=?",(now,s["order_id"]));c.execute("UPDATE checkout SET status='PAID' WHERE token_hash=?",(mac(token),));commit(c)
  shop_return_url="https://shop.umn.internal/shop?payment=success"
  return jsonify(ok=True,status="PAID",order_id=s["order_id"],invoice=s["invoice"],license_id=lid,charged_minor=s["amount_minor"],currency="RON",expires=exp,transaction=ref,shop_return_url=shop_return_url)
 except Exception:c.rollback();raise
 finally:c.close()
AI_CREDIT_CHECKOUT=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN AI Secure Checkout</title>
<style>*{box-sizing:border-box}body{margin:0;background:#f3f6fb;color:#142238;font:15px Arial}.box{max-width:620px;margin:4vh auto;background:white;padding:26px;border-radius:18px;box-shadow:0 18px 60px #10223a22}label{display:block;margin:11px 0;font-weight:600}input,select{width:100%;padding:12px;margin-top:6px;border:1px solid #cbd5e1;border-radius:8px;font:inherit}.grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px}.muted{color:#607089;font-size:13px}.summary{background:#edf4ff;padding:14px;border-radius:12px;line-height:1.7}.hidden{display:none!important}button{width:100%;padding:14px;background:#1769d2;color:white;border:0;border-radius:9px;font-weight:800;margin-top:12px}.note{font-size:12px;color:#52637b;line-height:1.5}@media(max-width:520px){.grid{grid-template-columns:1fr}.box{margin:10px;padding:18px}}</style>
<main class="box"><small>UMN · SECURE AI CHECKOUT</small><h1>⚡ Cumpără credite AI</h1>
<div class="summary"><b>Credite:</b> USD {{'%.2f'|format(order.credits_minor/100)}}<br><b>Total card virtual UMN:</b> {{'%.2f'|format(order.charge_minor/100)}} RON<br><b>Primești:</b> {{'{:,}'.format(order.credits_minor*100).replace(',','.')}} tokenuri · {{order.credits_minor//10}} mesaje · {{order.credits_minor//10}} minute de procesare</div>
<p class="muted">Conversie internă fixă UMN: 1 USD credit = 5,00 RON. Plățile sunt simulate exclusiv prin soldul cardului virtual UMN.</p>
<form id="pay">
<h3>Adresă de facturare</h3>
<label>Nume complet<input id="billName" required autocomplete="name" maxlength="160"></label>
<label>Adresă<input id="billStreet" required autocomplete="street-address" maxlength="160"></label>
<div class="grid"><label>Oraș<input id="billCity" required autocomplete="address-level2" maxlength="100"></label><label>Județ / Regiune<input id="billRegion" required autocomplete="address-level1" maxlength="100"></label></div>
<div class="grid"><label>Cod poștal<input id="billPostal" required autocomplete="postal-code" maxlength="24"></label><label>Țară<input id="billCountry" required autocomplete="country-name" maxlength="80" value="România"></label></div>
<h3>Card virtual UMN</h3>
<label>Titular card<input id="holder" required autocomplete="cc-name" maxlength="80"></label>
<label>Număr card<input id="number" required autocomplete="cc-number" inputmode="numeric" maxlength="23"></label>
<div class="grid"><label>Luna expirării<input id="month" required inputmode="numeric" maxlength="2" placeholder="MM"></label><label>Anul expirării<input id="year" required inputmode="numeric" maxlength="4" placeholder="YYYY"></label></div>
<label>CVV<input id="cvv" required maxlength="3" inputmode="numeric" autocomplete="cc-csc"></label>
<p class="note">Datele cardului sunt folosite numai pentru verificarea și debitarea virtuală UMN. Nu sunt salvate în jurnalul AI. După Pay Securely se deschide UMN Auth pentru parola Owner sau metoda 2FA configurată.</p>
<button id="payButton" type="submit">Pay Securely</button></form><p id="status" role="status"></p></main>
<script>
const csrf={{csrf|tojson}},token={{token|tojson}};let financePopup=null,afterAuth=null;
async function api(url,data){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),20000);try{const r=await fetch(url,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(data||{}),signal:controller.signal,cache:'no-store'});const raw=await r.text();let d={};try{d=JSON.parse(raw)}catch(e){d={error:raw.slice(0,600)||'Serverul a returnat un răspuns gol.'}}if(!r.ok)throw Error((d.error||'Cererea UMN Auth a eșuat')+' (HTTP '+r.status+')');return d}catch(e){if(e.name==='AbortError')throw Error('UMN Auth nu a răspuns în 20 de secunde. Verifică serviciul Auth și conexiunea HTTPS.');throw e}finally{clearTimeout(timer)}}
function popupNotice(popup,heading,detail){if(!popup||popup.closed)return;try{const doc=popup.document;doc.open();doc.write('<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Auth</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:22px;background:#07111f;color:#eef6ff;font:15px system-ui}main{width:min(520px,100%);padding:28px;border:1px solid #31516c;border-radius:18px;background:#102239}small{color:#6ee7f5;font-weight:800;letter-spacing:1px}h1{font-size:24px}p{line-height:1.6;color:#bfd0e1;overflow-wrap:anywhere}button{padding:11px 16px;border:0;border-radius:9px;background:#2563eb;color:white;font-weight:700}</style><main><small>UMN · SECURE AI CHECKOUT</small><h1 id="popupHeading"></h1><p id="popupDetail" role="status" aria-live="polite"></p><button id="popupClose" type="button">Închide fereastra</button></main></html>');doc.close();doc.getElementById('popupHeading').textContent=heading;doc.getElementById('popupDetail').textContent=String(detail||'Nu a fost furnizat un detaliu suplimentar.');doc.getElementById('popupClose').onclick=()=>popup.close()}catch(e){status.textContent='Nu am putut afișa mesajul în popup: '+String(e&&e.message||e)}}
function startProcessing(credentials){const billing={name:billName.value.trim(),street:billStreet.value.trim(),city:billCity.value.trim(),region:billRegion.value.trim(),postal_code:billPostal.value.trim(),country:billCountry.value.trim()};const payment={holder:holder.value,number:number.value.replace(/\s/g,''),month:month.value,year:year.value,cvv:cvv.value,billing_address:billing,...credentials};try{sessionStorage.setItem('umn-ai-checkout-'+token,JSON.stringify(payment))}catch(e){const detail='Browserul nu a putut păstra temporar datele plății: '+String(e&&e.message||e);status.textContent=detail;payButton.disabled=false;popupNotice(financePopup,'Checkout-ul nu poate continua',detail);return}location.assign('/account/buy/ai-credits/'+encodeURIComponent(token)+'?process=1')}
pay.addEventListener('submit',async e=>{e.preventDefault();payButton.disabled=true;status.textContent='Verific identitatea Owner…';const popup=window.open('about:blank','umn-ai-checkout-2fa','popup,width=520,height=760');if(!popup){status.textContent='Permite ferestrele pop-up pentru UMN Auth.';payButton.disabled=false;return}financePopup=popup;popupNotice(popup,'Conectare UMN Auth','Se verifică sesiunea Owner și se pregătește confirmarea securizată.');try{const d=await api('/api/finance/reauth/start',{});if(d.requires_2fa){const u=new URL(d.login_url);if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(u.pathname))throw Error('Link UMN Auth invalid.');u.searchParams.set('parent_origin',location.origin);afterAuth=()=>startProcessing({});popup.location.href=u.href;return}if(d.requires_password){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/password\/login\/[A-Za-z0-9_-]{40,80}$/.test(u.pathname))throw Error('Pagina de parolă UMN Auth are o adresă invalidă.');afterAuth=()=>startProcessing({});popup.location.href=u.href;return}throw Error('Metoda de reautentificare nu este disponibilă.')}catch(err){const detail=String(err&&err.message||err);status.textContent=detail;popupNotice(popup,'Nu s-a putut pregăti UMN Auth',detail+' Verifică serviciul Auth, identitatea Owner înregistrată și certificatul UMN Root CA.');payButton.disabled=false}});
window.addEventListener('message',async event=>{if(event.origin!=='https://auth.api.umn.internal:8443'||event.source!==financePopup||!event.data)return;if(event.data.type==='umn-finance-password-submit'){try{const result=await api('/api/finance/reauth/complete',{password:event.data.password});financePopup&&financePopup.postMessage({type:'umn-finance-password-result',ok:!!result.reauthenticated},'https://auth.api.umn.internal:8443');if(!result.reauthenticated)throw Error('Parola Owner nu a fost confirmată.');if(financePopup&&!financePopup.closed)financePopup.close();financePopup=null;if(afterAuth)afterAuth()}catch(err){financePopup&&financePopup.postMessage({type:'umn-finance-password-result',ok:false,error:err.message},'https://auth.api.umn.internal:8443');status.textContent=err.message;popupNotice(financePopup,'Autentificarea nu a reușit',err.message);payButton.disabled=false}return}if(event.data.type!=='umn-hosting-2fa-login')return;try{const d=await api('/api/login/2fa/complete',{assertion:event.data.assertion});if(!d.reauthenticated)throw Error(d.error||'Confirmarea UMN Auth a eșuat.');if(financePopup&&!financePopup.closed)financePopup.close();financePopup=null;if(afterAuth)afterAuth()}catch(err){status.textContent=err.message;popupNotice(financePopup,'Confirmarea UMN Auth a eșuat',err.message);payButton.disabled=false}});
</script></html>"""
AI_CREDIT_PROCESSING=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN · Procesare credite AI</title><style>*{box-sizing:border-box}html,body{margin:0;min-height:100%;background:#f3f6fb;color:#142238;font:16px system-ui,Arial}body{display:grid;place-items:center;padding:22px}.panel{width:min(560px,100%);background:#fff;border-radius:18px;padding:28px;box-shadow:0 18px 60px #10223a22}h1{font-size:23px;margin:0 0 12px}.muted{color:#607089;line-height:1.55}.state{margin:18px 0;padding:14px;border-radius:12px;background:#edf4ff;white-space:pre-wrap;overflow-wrap:anywhere}.state.error{background:#fff0f0;color:#8b1e1e}.state.success{background:#eaf8ef;color:#14532d}a{display:inline-block;margin-top:12px;padding:12px 16px;background:#1769d2;color:white;text-decoration:none;border-radius:9px;font-weight:700}</style><body><main class="panel"><h1 id="heading">Se procesează plata…</h1><p class="muted">Verificăm debitarea cardului virtual UMN și adăugarea creditelor. Nu închide această pagină până la afișarea rezultatului.</p><div id="state" class="state" role="status" aria-live="polite">Se pregătesc datele securizate…</div><a id="return" href="https://api.umn.internal:8443/account/ai/billing-and-usage" hidden>Deschide Billing and Usage</a></main><script>
const token={{token|tojson}},csrf={{csrf|tojson}};
let payment={};let storageError='';
try{const raw=sessionStorage.getItem('umn-ai-checkout-'+token)||'{}';payment=JSON.parse(raw);if(!payment||typeof payment!=='object')payment={};}catch(e){storageError='Browserul nu a putut citi datele temporare ale plății: '+String(e&&e.message||e)}
try{sessionStorage.removeItem('umn-ai-checkout-'+token)}catch(e){}
const returnBase='https://api.umn.internal:8443/account/ai/billing-and-usage';
const heading=document.getElementById('heading'),stateNode=document.getElementById('state'),returnLink=document.getElementById('return');
function showResult(kind,message){heading.textContent=kind==='success'?'Plata a fost confirmată':kind==='declined'?'Plata a fost refuzată':'Nu am putut confirma plata';stateNode.className='state '+(kind==='success'?'success':kind==='declined'?'error':'error');stateNode.textContent=message|| (kind==='success'?'Creditele au fost adăugate în cont.':'A apărut o problemă la confirmarea plății.');returnLink.hidden=false;returnLink.href=returnBase+'?payment='+encodeURIComponent(kind)+(message?'&reason='+encodeURIComponent(message):'');}
const wait=ms=>new Promise(resolve=>setTimeout(resolve,ms));
async function run(){await wait(250);if(storageError){showResult('error',storageError+' Nu s-a trimis nicio cerere de debitare.');return}if(!payment.number||!payment.billing_address){showResult('error','Lipsesc datele temporare de plată sau adresa de facturare. Nu s-a trimis nicio cerere de debitare.');return}
for(let attempt=0;attempt<4;attempt++){let response,data;try{response=await fetch('/api/account/buy/ai-credits/'+encodeURIComponent(token),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(payment),cache:'no-store'});const body=await response.text();try{data=JSON.parse(body)}catch(e){data={error:body.slice(0,700)||'Serverul a returnat un răspuns fără JSON.'}}}catch(e){if(attempt<3){stateNode.textContent='Conexiunea a fost întreruptă. Verificăm în siguranță rezultatul… ('+(attempt+1)+'/3)';await wait(1500);continue}showResult('error','Nu am putut obține confirmarea serverului: '+String(e&&e.message||e)+'. Verifică Billing and Usage înainte de orice nouă încercare.');return}
if(response.ok){showResult('success',data.email_pending?'Creditele au fost adăugate; confirmarea prin e-mail este încă în curs.':'Creditele au fost adăugate cu succes în contul tău.');return}
if(data.error==='payment_recorded_credit_delivery_pending'&&attempt<3){stateNode.textContent='Debitarea a fost înregistrată. Verificăm finalizarea adăugării creditelor…';await wait(1500);continue}
if(response.status===401&&data.error==='reauth_required'){showResult('error','Sesiunea de confirmare Owner a expirat înainte de debitare. Reîncarcă pagina de checkout și autentifică-te din nou.');return}
if(response.status===402){showResult('declined',data.error||'Cardul virtual nu a putut fi debitat.');return}
showResult('error',(data.error||'Serverul nu a putut confirma plata.')+' (HTTP '+response.status+'). Verifică Billing and Usage înainte să reîncerci.');return}
showResult('error','Plata a fost înregistrată, dar starea livrării creditelor nu a putut fi confirmată. Verifică Billing and Usage.')}
run().catch(e=>showResult('error','Eroare neașteptată în procesarea plății: '+String(e&&e.message||e)));
</script></body></html>"""

@bp.get("/account/buy/ai-credits/<token>")
def ai_credit_checkout_page(token):
 u=who()
 if not u:return redirect("/login")
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",token):abort(404)
 if request.args.get("process")=="1":
  return render_template_string(AI_CREDIT_PROCESSING,csrf=session.get("csrf",""),token=token)
 order,status=admin_finance_call("GET",u,action="/ai-credits/order/"+token)
 if status>=400:return err(str(order.get("error") or "Comanda AI nu este disponibilă."),status)
 return render_template_string(AI_CREDIT_CHECKOUT,csrf=session.get("csrf",""),token=token,order=order["order"])

@bp.post("/api/account/buy/ai-credits/<token>")
def ai_credit_checkout_pay(token):
 u=who()
 if not u:return err("Login required",401)
 if not csrf():return err("CSRF validation failed",403)
 if not re.fullmatch(r"[A-Za-z0-9_-]{32,64}",token):return err("Invalid checkout token.",404)
 d=request.get_json(silent=True) or {}
 now_auth=int(time.time())
 if int(session.get("owner_finance_reauth_until") or 0)<now_auth:
  if int(session.get("owner_finance_password_allowed_until") or 0)<now_auth:return err("reauth_required",401)
  reauth=current_app.config.get("UMN_FINANCE_REAUTH")
  if not callable(reauth) or not reauth(d):return err("Parola Owner nu este corectă.",401)
  session.pop("owner_finance_password_allowed_until",None);session["owner_finance_reauth_until"]=now_auth+300
 order_data,order_status=admin_finance_call("GET",u,action="/ai-credits/order/"+token)
 if order_status>=400:return err(str(order_data.get("error") or "Comanda AI nu este disponibilă."),order_status)
 order=order_data["order"];order_id=str(order["order_id"]);invoice=str(order["invoice"])
 billing=d.get("billing_address") if isinstance(d.get("billing_address"),dict) else {}
 billing={key:str(billing.get(key) or "").strip()[:160] for key in ("name","street","city","region","postal_code","country")}
 if any(not billing[key] for key in billing):return err("Completează toate câmpurile adresei de facturare.")
 pan=re.sub(r"\s+","",str(d.get("number") or ""));cvv=str(d.get("cvv") or "")
 try:m=int(d.get("month"));y=int(d.get("year"));y=y+2000 if y<100 else y
 except (TypeError,ValueError):m=0;y=0
 def notify_decline(reason):
  try:admin_finance_call("POST",u,{"owner":u,"order_id":order_id,"invoice":invoice,"credits_minor":int(order["credits_minor"]),"charge_minor":int(order["charge_minor"]),"billing_address":billing,"reason":reason},"/ai-credits/declined")
  except Exception:current_app.logger.exception("UMN AI credit decline notification failed for %s",order_id)
 if not re.fullmatch(r"\d{16}",pan) or not luhn(pan) or not re.fullmatch(r"\d{3}",cvv) or not 1<=m<=12:
  notify_decline("Datele cardului sunt incorecte.");return err("Datele cardului sunt incorecte.",402)
 c=db()
 try:
  card=c.execute("SELECT * FROM cards WHERE pan_digest=?",(mac(pan),)).fetchone()
  if not card:
   notify_decline("Cardul nu a fost găsit în contul Owner.");return err("Cardul nu a fost găsit în contul Owner.",402)
  if not card_share_authorized(c,card,u):
   notify_decline("Titularul nu a partajat cardul cu acest cont UMN.");return err("Titularul trebuie să partajeze cardul cu acest cont UMN înainte de plată.",403)
  if card["status"]!="ACTIVE":
   notify_decline("Cardul virtual este blocat sau inactiv.");return err("Cardul virtual este blocat sau inactiv.",402)
  if card["exp_month"]!=m or card["exp_year"]!=y:
   notify_decline("Data expirării cardului nu corespunde.");return err("Data expirării cardului nu corespunde.",402)
  if card["cvv_digest"]!=mac(card["card_id"]+":"+cvv):
   notify_decline("CVV-ul cardului este incorect.");return err("CVV-ul cardului este incorect.",402)
  if (y,m)<(datetime.now(timezone.utc).year,datetime.now(timezone.utc).month):
   notify_decline("Cardul virtual a expirat.");return err("Cardul virtual a expirat.",402)
 finally:c.close()
 debit_reference="UMN-AI-CREDITS-"+order_id
 card_owner=str(card["owner"])
 debit_payload={"owner":card_owner,"card_id":card["card_id"],"reference":debit_reference,"amount_minor":int(order["charge_minor"])}
 central,status=None,None
 for debit_attempt in range(2):
  try:
   central,status=admin_finance_call("POST",card_owner,debit_payload,"/cards/"+card["card_id"]+"/debit")
  except Exception:
   if debit_attempt==0:
    current_app.logger.warning("UMN AI credit debit response was interrupted; retrying the same idempotency reference %s.",debit_reference,exc_info=True)
    time.sleep(0.35)
    continue
   current_app.logger.exception("UMN AI credit debit could not be confirmed for %s.",order_id)
   return err("UMN Finance nu a putut confirma debitarea. Verifică Billing and Usage înainte să reîncerci.",503)
  if status in {500,502,503,504} and debit_attempt==0:
   current_app.logger.warning("UMN AI credit debit returned HTTP %s (%s); retrying the same idempotency reference %s.",status,str(central.get("error") or "unknown")[:120],debit_reference)
   time.sleep(0.35)
   continue
  break
 if status==402:
  notify_decline("Sold insuficient pe cardul virtual UMN.");return err("Sold insuficient pe cardul virtual UMN.",402)
 if status>=400:
  current_app.logger.error("UMN AI credit debit rejected: order=%s HTTP=%s error=%s",order_id,status,str(central.get("error") or "unknown")[:240])
  return err("UMN Finance nu a putut confirma debitarea (HTTP "+str(status)+"). Plata nu a fost finalizată.",503)
 purchase,pstatus=admin_finance_call("POST",u,{"owner":u,"order_id":order_id,"invoice":invoice,
  "credits_minor":int(order["credits_minor"]),"charge_minor":int(order["charge_minor"]),
  "debit_reference":debit_reference,"card_id":card["card_id"],"billing_address":billing},"/ai-credits/purchase")
 if pstatus>=400:return err("payment_recorded_credit_delivery_pending",503)
 return jsonify(ok=True,status="PAID",order_id=order_id,invoice=invoice,
  credits_minor=int(order["credits_minor"]),purchased_balance_minor=int(purchase.get("purchased_balance_minor",0)),
  billing_return_url="https://api.umn.internal:8443/account/ai/billing-and-usage?payment=success")

BANK=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Banking</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b1220;color:#e8eefc;font:15px system-ui}main{max-width:1000px;margin:30px auto;padding:18px}.panel,.metric{background:#151f32;border:1px solid #293852;border-radius:16px;padding:20px;margin:12px 0}.grid,.row{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}input,textarea,select{width:100%;padding:11px;margin:6px 0 14px;border:1px solid #43536e;border-radius:9px;background:#0b1220;color:white}button{background:#3b82f6;color:white;border:0;border-radius:9px;padding:11px 15px;margin:5px;cursor:pointer}.secondary{background:#293852}.big{font-size:24px;font-weight:700}.hidden{display:none!important}.card{padding:22px;border-radius:18px;color:white;min-height:155px;background:linear-gradient(135deg,#14243a,#334d70);margin:12px 0;box-shadow:0 20px 50px #0008;transform:perspective(900px) rotateY(-7deg) rotateX(3deg);transition:.3s}.card:hover{transform:perspective(900px) rotateY(0) rotateX(0)}.cardtop{display:flex;justify-content:space-between;font-size:12px;letter-spacing:.12em}.cardnum{margin-top:32px;font:18px ui-monospace,monospace;letter-spacing:.12em}.cardbottom{display:flex;justify-content:space-between;margin-top:12px;font-size:11px}.item{padding:12px;border-bottom:1px solid #293852}#notice{white-space:pre-wrap;color:#a7f3d0}.stepbar{display:flex;gap:7px;flex-wrap:wrap;margin:15px 0}.stepdot{padding:7px 10px;border-radius:20px;background:#293852;color:#aab8cf;font-size:12px}.stepdot.active{background:#245d9c;color:white}.wizardstep{min-height:180px}.extras label{display:block;padding:8px}.summary{background:#0b1427;padding:14px;border-radius:12px;line-height:1.8}
</style>
<main><p><a href="/">← Minecraft Hosting</a></p><h1>🏦 UMN Banking</h1><p>Monedă virtuală internă UMN; nu reprezintă bani sau carduri bancare reale.</p>
<section id="setup" class="panel"><h2>Create Bank</h2><label>Nume<input id="bname" maxlength="64"></label><label>Denumire juridică<input id="legal" maxlength="120"></label><label>Descriere<textarea id="desc" maxlength="500"></textarea></label><div class="row"><label>Țară<input id="country" value="Romania"></label><label>Website HTTPS<input id="website"></label></div><label>E-mail contact<input id="contact" type="email"></label><button onclick="createBank()">Create Bank</button></section>
<div id="dash" class="hidden"><div class="grid"><div class="metric">Banca<div class="big" id="bn"></div><small id="bid"></small></div><div class="metric">Cont<div class="big" id="acct"></div></div><div class="metric">Sold<div class="big" id="bal">0 RON</div></div></div>
<section class="panel"><h2>Create Card · Card Studio</h2><div class="stepbar" id="stepbar"><span class="stepdot active">1 · Rețea</span><span class="stepdot">2 · Design</span><span class="stepdot">3 · Preview 3D</span><span class="stepdot">4 · Extra</span><span class="stepdot">5 · Confirmare</span></div>
<div id="step1" class="wizardstep"><h3>1. Alege rețeaua virtuală</h3><div class="row"><label>Rețea<select id="net"><option value="VISA">Visa</option><option value="MASTERCARD">Mastercard</option></select></label><label>Titular<input id="holder" maxlength="80" placeholder="Numele de pe card"></label></div><button onclick="nextStep()">Continuă →</button></div>
<div id="step2" class="wizardstep hidden"><h3>2. Personalizează cardul</h3><div class="row"><label>Culoare<input id="color" type="color" value="#14243a" oninput="updatePreview()"></label><label>Text personalizat<input id="cardtext" maxlength="24" placeholder="Ex. UMN PREMIUM" oninput="updatePreview()"></label></div><button class="secondary" onclick="prevStep()">← Înapoi</button><button onclick="nextStep()">Continuă →</button></div>
<div id="step3" class="wizardstep hidden"><h3>3. Verifică designul 3D</h3><div class="card" id="preview"><div class="cardtop"><b>UMN VIRTUAL</b><span id="previewNetwork">VISA</span></div><div id="previewText" style="margin-top:20px;font-weight:800">YOUR BANK</div><div class="cardnum">•••• •••• •••• ••••</div><div class="cardbottom"><span id="previewHolder">CARD HOLDER</span><span>UMN</span></div></div><button class="secondary" onclick="prevStep()">← Înapoi</button><button onclick="nextStep()">Looks Good ✓</button></div>
<div id="step4" class="wizardstep hidden"><h3>4. Opțiuni suplimentare (opțional)</h3><div class="extras"><label><input type="checkbox" value="contactless"> Plăți contactless interne</label><label><input type="checkbox" value="online"> Plăți online în UMN Shop</label><label><input type="checkbox" value="notifications"> Notificări tranzacții</label><label><input type="checkbox" value="spending_alerts"> Alerte de cheltuieli</label></div><button class="secondary" onclick="prevStep()">← Înapoi</button><button onclick="nextStep()">Continuă →</button></div>
<div id="step5" class="wizardstep hidden"><h3>5. Rezumat și emitere</h3><div class="summary" id="cardSummary"></div><p class="muted">Soldul inițial al cardului este 0 RON. Cardul este virtual și funcționează exclusiv în sistemul intern UMN.</p><button class="secondary" onclick="prevStep()">← Înapoi</button><button onclick="createCard()">Create Card</button></div>
<div id="newcard" class="summary hidden"></div><div id="cards"></div></section><section class="panel"><h2>Shop</h2><a href="/shop/open">Deschide UMN Shop →</a></section><section class="panel"><h2>Tranzacții</h2><div id="ledger"></div></section></div><p id="notice"></p>
<script>
const csrf={{csrf|tojson}};let wizardStep=1;
async function api(u,d){let r=await fetch(u,{method:d?'POST':'GET',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:d?JSON.stringify(d):undefined,cache:'no-store'}),x=await r.json();if(!r.ok)throw Error(x.error||'Eroare');return x}
function msg(x){document.getElementById('notice').textContent=x}
function updatePreview(){const p=document.getElementById('preview');p.style.background='linear-gradient(135deg,'+color.value+',#334d70)';document.getElementById('previewText').textContent=cardtext.value||'YOUR BANK';document.getElementById('previewNetwork').textContent=net.value;document.getElementById('previewHolder').textContent=holder.value||'CARD HOLDER'}
function showStep(n){wizardStep=n;for(let i=1;i<=5;i++)document.getElementById('step'+i).classList.toggle('hidden',i!==n);document.querySelectorAll('.stepdot').forEach((x,i)=>x.classList.toggle('active',i===n-1));if(n===3)updatePreview();if(n===5){const extras=[...document.querySelectorAll('.extras input:checked')].map(x=>x.parentElement.textContent.trim());cardSummary.textContent='Rețea: '+net.value+' · Titular: '+holder.value+' · Culoare: '+color.value+' · Text: '+(cardtext.value||'UMN VIRTUAL')+' · Extra: '+(extras.join(', ')||'Niciuna')}}
function nextStep(){if(wizardStep===1&&holder.value.trim().length<2){msg('Introdu numele titularului.');return}showStep(Math.min(5,wizardStep+1))}
function prevStep(){showStep(Math.max(1,wizardStep-1))}
async function load(){const setupPanel=document.getElementById('setup'),dashboard=document.getElementById('dash');setupPanel.classList.remove('hidden');dashboard.classList.add('hidden');msg('Se încarcă UMN Banking…');try{const d=await api('/api/bank/overview');if(!d.institution){msg('Bine ai venit! Configurează banca UMN pentru a începe.');return}setupPanel.classList.add('hidden');dashboard.classList.remove('hidden');document.getElementById('bn').textContent=d.institution.name;document.getElementById('bid').textContent=d.institution.bank_id;document.getElementById('acct').textContent=d.account?.account_id||'—';document.getElementById('bal').textContent=d.account?.balance_minor==null?'Indisponibil':(d.account.balance_minor/100).toFixed(2)+' RON';if(d.finance_error)msg(d.finance_error);else msg('Banca UMN este activă.');const cardsRoot=document.getElementById('cards');cardsRoot.replaceChildren();if(!d.cards.length)cardsRoot.textContent='Niciun card emis încă.';for(const card of d.cards){const row=document.createElement('div');row.className='item';const details=document.createElement('span');details.textContent=card.network+' •••• '+card.last4+' · '+String(card.exp_month).padStart(2,'0')+'/'+card.exp_year+' · '+card.status+' · Sold: '+(card.balance_minor==null?'Indisponibil':(card.balance_minor/100).toFixed(2)+' RON')+' ';row.append(details);const reveal=document.createElement('button');reveal.type='button';reveal.textContent='Afișează date';reveal.addEventListener('click',()=>revealCard(card.card_id));row.append(reveal);const shareInput=document.createElement('input');shareInput.placeholder='Username UMN al prietenului';shareInput.maxLength=128;shareInput.style.maxWidth='190px';row.append(shareInput);const shareButton=document.createElement('button');shareButton.type='button';shareButton.textContent='Partajează cardul';shareButton.addEventListener('click',()=>shareCard(card.card_id,shareInput.value));row.append(shareButton);const revokeButton=document.createElement('button');revokeButton.type='button';revokeButton.className='secondary';revokeButton.textContent='Revocă accesul';revokeButton.addEventListener('click',()=>unshareCard(card.card_id,shareInput.value));row.append(revokeButton);const blockButton=document.createElement('button');blockButton.type='button';blockButton.className='secondary';blockButton.textContent='Blochează';blockButton.addEventListener('click',()=>blockCard(card.card_id));row.append(blockButton);cardsRoot.append(row)}const ledgerRoot=document.getElementById('ledger');ledgerRoot.replaceChildren();if(!d.transactions.length)ledgerRoot.textContent='Nicio tranzacție.';for(const tx of d.transactions){const row=document.createElement('div');row.className='item';row.textContent=tx.kind+' · '+(tx.amount_minor/100).toFixed(2)+' RON · '+tx.reference;ledgerRoot.append(row)}}catch(e){msg('Nu s-a putut încărca banca: '+e.message+' · Reîncearcă; formularul de înființare rămâne disponibil dacă nu ai creat încă banca.')}}
async function createBank(){try{let d=await api('/api/bank/create',{name:bname.value,legal_name:legal.value,description:desc.value,country:country.value,website:website.value,contact_email:contact.value});msg(d.message);load()}catch(e){msg(e.message)}}
async function createCard(){try{const extras=[...document.querySelectorAll('.extras input:checked')].map(x=>x.value);let d=await api('/api/bank/cards',{network:net.value,holder:holder.value,design:{color:color.value,text:cardtext.value,extras}});newcard.classList.remove('hidden');newcard.textContent=d.card.network+' · '+d.card.number+' · Numărul complet, expirarea și CVV sunt protejate. Apasă „Afișează date” pentru verificarea UMN Auth.';msg(d.card.notice);showStep(1);load()}catch(e){msg(e.message)}}
let financeReauthPopup=null,financeReauthDone=null;
async function startFinanceReauth(done){let popup=window.open('about:blank','umn-finance-reauth','popup,width=520,height=760');if(!popup){msg('Permite ferestrele pop-up pentru UMN Auth.');return}try{popup.document.write('<!doctype html><meta charset="utf-8"><title>UMN Auth</title><body style="font:16px Arial;background:#07111f;color:white;display:grid;place-items:center;min-height:90vh"><p>Se deschide UMN Auth în siguranță…</p></body>');const d=await api('/api/finance/reauth/start',{});if(d.requires_2fa){const u=new URL(d.login_url);if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(u.pathname))throw Error('Link UMN Auth invalid.');financeReauthDone=done;financeReauthPopup=popup;popup.location.href=u.href;return}if(d.requires_password){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/password\/login\/[A-Za-z0-9_-]{40,80}$/.test(u.pathname))throw Error('Pagina de parolă UMN Auth are o adresă invalidă.');financeReauthDone=done;financeReauthPopup=popup;popup.location.href=u.href;return}throw Error('Metoda de reautentificare nu este disponibilă.')}catch(e){if(!popup.closed)popup.close();msg(e.message)}}
window.addEventListener('message',async event=>{if(event.origin!=='https://auth.api.umn.internal:8443'||event.source!==financeReauthPopup||!event.data)return;if(event.data.type==='umn-finance-password-submit'){try{const result=await api('/api/finance/reauth/complete',{password:event.data.password});financeReauthPopup&&financeReauthPopup.postMessage({type:'umn-finance-password-result',ok:!!result.reauthenticated},'https://auth.api.umn.internal:8443');if(!result.reauthenticated)throw Error('Parola Owner nu a fost confirmată.');if(financeReauthPopup&&!financeReauthPopup.closed)financeReauthPopup.close();financeReauthPopup=null;const done=financeReauthDone;financeReauthDone=null;if(done)await done({})}catch(e){financeReauthPopup&&financeReauthPopup.postMessage({type:'umn-finance-password-result',ok:false,error:e.message},'https://auth.api.umn.internal:8443');msg(e.message)}return}if(event.data.type!=='umn-hosting-2fa-login')return;try{const d=await api('/api/login/2fa/complete',{assertion:event.data.assertion});if(!d.reauthenticated)throw Error(d.error||'Confirmarea 2FA a eșuat.');if(financeReauthPopup&&!financeReauthPopup.closed)financeReauthPopup.close();financeReauthPopup=null;const done=financeReauthDone;financeReauthDone=null;if(done)await done({});}catch(e){msg(e.message)}});
async function revealCard(id){await startFinanceReauth(async credentials=>{try{let d=await api('/api/bank/cards/'+encodeURIComponent(id)+'/reveal',credentials);newcard.classList.remove('hidden');newcard.textContent=d.card.network+' · '+d.card.number+' · '+String(d.card.expiry_month).padStart(2,'0')+'/'+d.card.expiry_year+' · CVV '+d.card.cvv;msg('Date afișate după confirmarea identității prin UMN Auth. Nu partaja aceste informații.')}catch(e){msg(e.message)}})}
async function shareCard(id,username){try{if(!username.trim())throw Error('Introdu username-ul UMN al prietenului.');await api('/api/bank/cards/'+encodeURIComponent(id)+'/share',{username:username.trim(),enabled:true});msg('Card partajat cu '+username.trim()+'. Titularul îl poate revoca oricând.')}catch(e){msg(e.message)}}
async function unshareCard(id,username){try{if(!username.trim())throw Error('Introdu username-ul UMN căruia îi revoci accesul.');await api('/api/bank/cards/'+encodeURIComponent(id)+'/share',{username:username.trim(),enabled:false});msg('Partajarea cardului cu '+username.trim()+' a fost revocată.')}catch(e){msg(e.message)}}
async function blockCard(id){try{await api('/api/bank/cards/'+encodeURIComponent(id)+'/block',{});msg('Card blocat.');load()}catch(e){msg(e.message)}}
load();
</script></main></html>"""
SHOP=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Shop</title>
<style>*{box-sizing:border-box}body{background:#0b1220;color:#e8eefc;font:16px system-ui}.wrap{max-width:900px;margin:35px auto;padding:20px}.panel{background:#151f32;border:1px solid #293852;border-radius:16px;padding:22px;margin:15px 0}.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:14px}.plan{background:#101a2d;border:1px solid #344968;border-radius:14px;padding:18px}.plan h2{margin-top:0}.price{font-size:28px;font-weight:850}label{display:block;margin:10px 0}select,input{padding:10px;border-radius:8px;background:#0b1220;color:white;border:1px solid #43536e}button{background:#3b82f6;color:white;border:0;border-radius:9px;padding:12px 16px;cursor:pointer;font-weight:750}.secondary{background:#293852}.hidden{display:none!important}.summary{line-height:1.9;background:#0b1427;padding:16px;border-radius:12px;margin:12px 0}#out{white-space:pre-wrap;color:#a7f3d0}.shophead{display:flex;align-items:center;justify-content:space-between;gap:12px}.cart-button{font-size:16px}.cart-badge{display:inline-block;background:#fff;color:#152033;border-radius:20px;padding:2px 8px;margin-left:5px}</style>
<main class="wrap"><div class="shophead"><div><a href="/bank" style="color:#9eafce">← Banking</a><h1>🛍️ UMN Shop</h1></div><button class="cart-button" onclick="openCart()">🛒 Coș <span class="cart-badge" id="cartCount">0</span></button></div><p>Licențe virtuale UMN. Plățile sunt procesate exclusiv prin soldul intern UMN.</p><p>{% if username %}Cont UMN: <b>{{username}}</b>{% endif %}</p>{% if not username %}<section class="panel"><h2>Autentificare UMN</h2><label>Username<input id="shopLoginUsername" autocomplete="username"></label><label>Parolă<input id="shopLoginPassword" type="password" autocomplete="current-password"></label><button type="button" onclick="shopLogin()">Autentifică-te</button><p id="shopLoginNotice" role="status" aria-live="polite"></p></section>{% endif %}
<section class="panel" id="premiumPanel"><h2>✨ UMN Premium</h2><p>1.000.000 tokenuri AI · 40.000 mesaje · 40.000 unități de procesare lunar, cu reportarea integrală a soldului nefolosit.</p><p><b>40% reducere</b> la achizițiile eligibile de credite AI și produse Shop. Website Hosting Full inclus cât timp abonamentul este activ.</p><div class="plans"><div class="plan"><h3>Lunar</h3><div class="price">71,99 RON <small>/ lună</small></div><button type="button" onclick="premiumSubscribe('monthly')">Alege lunar</button></div><div class="plan"><h3>Anual</h3><div class="price">691,10 RON <small>/ an</small></div><p><s>863,88 RON</s> · 20% reducere în primul an. Reînnoire ulterioară: 863,88 RON/an.</p><button type="button" onclick="premiumSubscribe('annual')">Alege anual</button></div></div><div class="summary" id="premiumState">Se verifică abonamentul…</div><label>Card UMN pentru abonament<select id="premiumCard"><option value="">Se încarcă cardurile…</option></select></label><p id="premiumNotice" role="status" aria-live="polite"></p><div id="premiumManage" class="hidden"><button class="secondary" type="button" onclick="premiumAdvance()">Plătește în avans</button> <button type="button" style="background:#b91c1c" onclick="premiumCancel()">Anulează abonamentul</button></div></section><section class="panel"><div class="plans"><div class="plan"><h2>FULL</h2><div class="price">30 RON <small>/ 30 zile</small></div><p>Toate funcțiile incluse în pachetul complet UMN.</p><label>Durată<select id="fm"><option value="1">1 lună</option><option value="2">2 luni</option><option value="3">3 luni</option><option value="6">6 luni</option><option value="12">12 luni</option><option value="24">24 luni</option></select></label><button onclick="addToCart('FULL')">Adaugă în coș</button></div>
<div class="plan"><h2>CUSTOM</h2><div class="price">De la 10 RON <small>/ lună</small></div><p>Alege numai funcțiile de care ai nevoie.</p><label>Durată<select id="cm"><option value="1">1 lună</option><option value="2">2 luni</option><option value="3">3 luni</option><option value="6">6 luni</option><option value="12">12 luni</option><option value="24">24 luni</option></select></label><div id="fs"></div><button onclick="addToCart('CUSTOM')">Adaugă în coș</button></div></div></section>
<section id="cart" class="panel hidden"><h2>🛒 Coșul meu</h2><div class="summary" id="cartSummary">Coșul este gol.</div><button class="secondary" onclick="closeCart()">Continuă cumpărăturile</button><button id="continueCheckout" onclick="checkout()" disabled>Continue to Checkout →</button></section><p id="out"></p>
<script>
const csrf={{csrf|tojson}},features={{features|tojson}};let cartItem=null;

async function premiumFetch(url,body){const r=await fetch(url,{method:body?'POST':'GET',credentials:'same-origin',headers:body?{'Content-Type':'application/json','X-CSRF-Token':csrf}:{},body:body?JSON.stringify(body):undefined,cache:'no-store'});const d=await r.json().catch(()=>({error:'Răspuns UMN invalid.'}));if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d}
let premiumPopup=null,premiumAfterAuth=null;
async function premiumReauth(done){
 const popup=window.open('about:blank','umn-premium-auth','popup,width=520,height=760');if(!popup)throw Error('Permite ferestrele pop-up pentru UMN Auth.');premiumPopup=popup;premiumAfterAuth=done;
 const r=await fetch('/api/finance/reauth/start',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:'{}',cache:'no-store'});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'UMN Auth indisponibil.');
 if(d.requires_2fa){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(u.pathname))throw Error('Link UMN Auth invalid.');u.searchParams.set('parent_origin',location.origin);popup.location.href=u.href;return}
 if(d.requires_password){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/password\/login\/[A-Za-z0-9_-]{40,80}$/.test(u.pathname))throw Error('Pagina de parolă UMN Auth invalidă.');popup.location.href=u.href;return}
 throw Error('Metoda UMN Auth nu este disponibilă.');
}
window.addEventListener('message',async event=>{
 if(!premiumPopup||event.source!==premiumPopup||event.origin!=='https://auth.api.umn.internal:8443'||!event.data)return;
 try{
  if(event.data.type==='umn-hosting-2fa-login'){const r=await premiumFetch('/api/login/2fa/complete',{assertion:event.data.assertion});if(!r.reauthenticated)throw Error('Confirmarea 2FA a eșuat.')}
  else if(event.data.type==='umn-finance-password-submit'){const r=await premiumFetch('/api/finance/reauth/complete',{password:event.data.password});premiumPopup.postMessage({type:'umn-finance-password-result',ok:!!r.reauthenticated},'https://auth.api.umn.internal:8443');if(!r.reauthenticated)throw Error('Parola Owner nu a fost acceptată.')}
  else return;
  if(!premiumPopup.closed)premiumPopup.close();premiumPopup=null;const fn=premiumAfterAuth;premiumAfterAuth=null;if(fn)await fn();
 }catch(e){premiumNotice.textContent=e.message}
});
async function loadPremium(){
 try{const d=await premiumFetch('/api/subscriptions');const sel=document.getElementById('premiumCard');sel.innerHTML='<option value="">Alege cardul UMN</option>'+d.cards.filter(c=>c.status==='ACTIVE').map(c=>'<option value="'+c.card_id+'">'+c.network+' •••• '+c.last4+' · '+c.holder+'</option>').join('');
 const x=d.subscription;if(x&&['ACTIVE','PAST_DUE'].includes(x.status)){premiumState.textContent='UMN Premium '+x.status+' · '+x.plan+' · următoarea debitare: '+new Date(x.next_charge_at*1000).toLocaleString('ro-RO')+' · sold disponibil: '+x.remaining_tokens.toLocaleString('ro-RO')+' tokenuri, '+x.remaining_messages.toLocaleString('ro-RO')+' mesaje și '+x.remaining_processing.toLocaleString('ro-RO')+' unități de procesare.';premiumManage.classList.remove('hidden');premiumCard.value=x.card_id}else if(x&&x.status==='CANCELLED'){premiumState.textContent='Abonamentul a fost anulat.'}else{premiumState.textContent='Nu ai un abonament UMN Premium activ.'}
 }catch(e){premiumState.textContent=e.message}
}
async function premiumSubscribe(plan){const tab=window.open('about:blank','_blank');if(!tab){premiumNotice.textContent='Permite ferestrele pop-up pentru checkout.umn.internal.';return}premiumNotice.textContent='Se pregătește checkout-ul UMN Premium…';try{const d=await premiumFetch('/api/subscriptions/checkout',{plan});tab.location.replace(d.checkout_path);premiumNotice.textContent='Checkout-ul UMN Premium a fost deschis într-o filă nouă.'}catch(e){try{tab.close()}catch(ignore){}premiumNotice.textContent=e.message}}
async function premiumCancel(){if(!confirm('Confirmi anularea UMN Premium? Abonamentul nu se va mai reînnoi. Pentru planul anual, lunile complete neutilizate sunt rambursate în soldul virtual UMN.'))return;try{premiumNotice.textContent='Confirmă anularea în UMN Auth…';await premiumReauth(async()=>{const d=await premiumFetch('/api/subscriptions/cancel',{});premiumNotice.textContent='Abonament anulat. Rambursare virtuală: '+(d.virtual_refund_minor/100).toFixed(2)+' RON.';await loadPremium()})}catch(e){premiumNotice.textContent=e.message}}
async function premiumAdvance(){try{premiumNotice.textContent='Confirmă plata în avans în UMN Auth…';await premiumReauth(async()=>{const d=await premiumFetch('/api/subscriptions/pay-in-advance',{});premiumNotice.textContent='Plată în avans confirmată: '+(d.paid_minor/100).toFixed(2)+' RON.';await loadPremium()})}catch(e){premiumNotice.textContent=e.message}}
loadPremium();

async function shopLogin(){
 const notice=document.getElementById('shopLoginNotice');const popup=window.open('about:blank','umn-shop-login','popup,width=520,height=760');
 if(!popup){notice.textContent='Permite ferestrele pop-up pentru confirmarea UMN Auth.';return}
 try{
  const response=await fetch('/api/login',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({username:document.getElementById('shopLoginUsername').value,password:document.getElementById('shopLoginPassword').value}),cache:'no-store'});
  const data=await response.json().catch(()=>({error:'Răspuns UMN Login invalid.'}));if(!response.ok)throw Error(data.error||('Login HTTP '+response.status));
  if(data.requires_2fa){const url=new URL(data.login_url||'');if(url.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(url.pathname))throw Error('Link UMN Auth invalid.');url.searchParams.set('parent_origin',location.origin);
   const onMessage=async event=>{if(event.origin!=='https://auth.api.umn.internal:8443'||event.source!==popup||!event.data||event.data.type!=='umn-hosting-2fa-login')return;window.removeEventListener('message',onMessage);try{const done=await fetch('/api/login/2fa/complete',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({assertion:event.data.assertion}),cache:'no-store'});const result=await done.json().catch(()=>({error:'Răspuns UMN Auth invalid.'}));if(!done.ok)throw Error(result.error||('UMN Auth HTTP '+done.status));popup.close();location.reload()}catch(error){notice.textContent=error.message;}};
   window.addEventListener('message',onMessage);popup.location.href=url.href;notice.textContent='Confirmă autentificarea în fereastra UMN Auth.';return;
  }
  popup.close();location.reload();
 }catch(error){if(!popup.closed)popup.close();notice.textContent=error.message||'Autentificarea UMN a eșuat.'}
}const paymentParams=new URLSearchParams(location.search),paymentState=paymentParams.get('payment'),paymentReason=paymentParams.get('reason');if(paymentState==='success')out.textContent='✓ Plata a fost confirmată. Verifică e-mailul UMN pentru factură și licență.';else if(paymentState==='declined')out.textContent='Plata a fost refuzată: '+(paymentReason||'verifică datele cardului și soldul.');else if(paymentState==='error')out.textContent='Plata nu a putut fi confirmată: '+(paymentReason||'serviciul de plată este temporar indisponibil.')+' Nu încerca din nou până nu verifici starea comenzii.';
if(paymentParams.get('subscription')==='success')premiumNotice.textContent='✓ UMN Premium a fost activat cu succes prin UMN Bank.';
document.getElementById('fs').innerHTML=features.map(([k,v])=>'<label><input type="checkbox" value="'+k+'"> '+v+' <small>+5 RON/lună</small></label>').join('');
function addToCart(plan){const months=Number(plan==='FULL'?fm.value:cm.value),items=plan==='CUSTOM'?[...document.querySelectorAll('#fs input:checked')].map(x=>x.value):[];if(plan==='CUSTOM'&&!items.length){out.textContent='Selectează cel puțin o funcție Custom.';return}cartItem={plan,months,features:items};const monthly=plan==='FULL'?30:10+5*items.length,total=monthly*months;cartSummary.textContent=plan+' · '+months+' luni · '+monthly.toFixed(2)+' RON/lună · Total '+total.toFixed(2)+' RON · '+(plan==='FULL'?'Pachet complet':items.join(', '));cartCount.textContent='1';continueCheckout.disabled=false;out.textContent='Produs adăugat în coș.'}
function openCart(){cart.classList.remove('hidden');cart.scrollIntoView({behavior:'smooth',block:'center'})}function closeCart(){cart.classList.add('hidden')}
async function checkout(){if(!cartItem)return;const checkoutTab=window.open('about:blank','_blank');if(!checkoutTab){out.textContent='Permite ferestrele pop-up pentru UMN Shop ca să deschidem checkout-ul într-o filă nouă.';return}try{checkoutTab.opener=null}catch(e){}continueCheckout.disabled=true;out.textContent='Se pregătește checkout-ul securizat…';try{const r=await fetch('/api/shop/orders',{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(cartItem)}),d=await r.json();if(!r.ok)throw Error(d.error||'Comanda nu a putut fi creată.');checkoutTab.location.replace(d.checkout_path);out.textContent='Checkout-ul securizat a fost deschis într-o filă nouă.'}catch(e){try{checkoutTab.close()}catch(ignored){}continueCheckout.disabled=false;out.textContent=e.message}}
</script></main></html>"""
CHECKOUT=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Secure Checkout</title><style>body{background:#f4f6fa;color:#152033;font:15px Arial}.box{max-width:520px;margin:7vh auto;background:white;padding:28px;border-radius:18px}label{display:block;margin:14px 0}input{width:100%;padding:12px;box-sizing:border-box;border:1px solid #ccd4e0;border-radius:8px}button{width:100%;padding:14px;background:#1769d2;color:white;border:0;border-radius:8px}.hidden{display:none!important}</style><main class="box"><small>UMN · SECURE CHECKOUT</small><h1>Confirmă plata</h1><p>{{order.plan}} · {{order.months}} luni</p><h2>{{"%.2f"|format(order.amount_minor/100)}} RON</h2><form id="pay"><label>Titular<input id="holder" autocomplete="cc-name"></label><label>Număr card<input id="number" required autocomplete="cc-number" inputmode="numeric"></label><div style="display:flex;gap:8px"><label>MM<input id="month" required inputmode="numeric"></label><label>YYYY<input id="year" required inputmode="numeric"></label><label>CVV<input id="cvv" required maxlength="3" inputmode="numeric"></label></div><button id="payButton">Pay Securely</button></form><p id="status"></p></main><script>
const csrf={{csrf|tojson}},token={{token|tojson}};let financePopup=null,afterAuth=null,paymentCredentials={};
async function api(url,data){const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),15000);try{const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(data||{}),signal:controller.signal,cache:'no-store'});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||('UMN Auth returned HTTP '+r.status));return d}catch(e){if(e.name==='AbortError')throw Error('UMN Auth nu a răspuns în 15 secunde. Verifică serviciul Auth și certificatul HTTPS.');throw e}finally{clearTimeout(timer)}}
function financeErrorText(error){if(typeof error==='string'&&error.trim())return error;if(error&&typeof error.message==='string'&&error.message.trim())return error.message;if(error&&typeof error.error==='string'&&error.error.trim())return error.error;return 'Eroare necunoscută la conectarea cu UMN Auth.'}
function popupNotice(popup,heading,detail){if(!popup||popup.closed)return;try{const doc=popup.document;doc.open();doc.write('<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Secure Checkout</title><style>*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;background:#07111f;color:#eef6ff;font:15px system-ui;padding:22px}main{width:min(520px,100%);padding:28px;border:1px solid #31516c;border-radius:18px;background:#102239}small{color:#6ee7f5;font-weight:800;letter-spacing:1px}h1{font-size:25px}p{line-height:1.6;color:#bfd0e1;overflow-wrap:anywhere}button{padding:11px 16px;border:0;border-radius:9px;background:#2563eb;color:white;font-weight:700}</style><main><small>UMN · SECURE CHECKOUT</small><h1 id="popupHeading"></h1><p id="popupDetail" role="status" aria-live="polite"></p><button id="popupClose" type="button">Închide fereastra</button></main></html>');doc.close();doc.getElementById('popupHeading').textContent=heading;doc.getElementById('popupDetail').textContent=String(detail||'Nu a fost furnizat un detaliu suplimentar de către UMN Auth.');doc.getElementById('popupClose').onclick=()=>popup.close()}catch(e){try{popup.location.href='about:blank'}catch(ignored){}}}
function startProcessing(credentials){paymentCredentials={holder:holder.value,number:number.value.replace(/\s/g,''),month:month.value,year:year.value,cvv:cvv.value,...credentials};try{sessionStorage.setItem('umn-checkout-'+token,JSON.stringify(paymentCredentials))}catch(e){status.textContent='Browserul nu a putut păstra temporar datele checkout-ului. Activează stocarea site-ului și încearcă din nou.';payButton.disabled=false;return}location.assign('/checkout/payment/session/'+encodeURIComponent(token)+'?process=1')}
async function processPayment(){for(let attempt=0;attempt<4;attempt++){let r,d;try{r=await fetch('/api/checkout/payment/'+encodeURIComponent(token),{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(paymentCredentials)});d=await r.json()}catch(e){if(attempt<3){await new Promise(x=>setTimeout(x,1500));continue}document.body.textContent='Processing could not be confirmed. Do not retry payment; contact admin@admin.umn.internal.';return}if(r.ok){document.body.textContent='Processing complete.';location.replace(d.shop_return_url||'https://shop.umn.internal/shop?payment=success');return}if(d.error==='payment_recorded_license_delivery_pending'&&attempt<3){await new Promise(x=>setTimeout(x,1500));continue}document.body.textContent='Payment declined.';setTimeout(()=>location.replace('https://shop.umn.internal/shop?payment=declined'),2000);return}}
pay.addEventListener('submit',async e=>{e.preventDefault();payButton.disabled=true;status.textContent='Verific conexiunea securizată UMN Auth…';const popup=window.open('about:blank','umn-checkout-2fa','popup,width=520,height=760');if(!popup){status.textContent='Permite ferestrele pop-up pentru UMN Auth și încearcă din nou.';payButton.disabled=false;return}popupNotice(popup,'Conectare UMN Auth','Se verifică sesiunea Owner și conexiunea HTTPS. Fereastra va afișa orice eroare în loc să se închidă fără explicații.');try{const d=await api('/api/finance/reauth/start',{});if(d.requires_2fa){const u=new URL(d.login_url);if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(u.pathname))throw Error('Link UMN Auth invalid sau cu origine neașteptată.');u.searchParams.set('parent_origin',location.origin);afterAuth=()=>startProcessing({});financePopup=popup;popup.location.href=u.href;status.textContent='Confirmă autentificarea în fereastra UMN Auth.';return}if(d.requires_password){if(!d.login_url)throw Error('UMN Auth nu a returnat pagina securizată pentru parolă.');const authUrl=new URL(d.login_url);if(authUrl.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/password\/login\/[A-Za-z0-9_-]{40,80}$/.test(authUrl.pathname))throw Error('Pagina de parolă UMN Auth are o adresă invalidă.');financePopup=popup;afterAuth=()=>startProcessing({});popup.location.href=authUrl.href;status.textContent='Introdu parola numai în pagina UMN Auth.';return}throw Error('Metoda de reautentificare nu este disponibilă.')}catch(err){const detail=financeErrorText(err);status.textContent=detail;popupNotice(popup,'Nu s-a putut deschide UMN Auth',detail+' Verifică dacă auth.api.umn.internal:8443 este accesibil și dacă certificatul UMN Root CA este de încredere.');payButton.disabled=false}});
window.addEventListener('message',async event=>{if(event.origin!=='https://auth.api.umn.internal:8443'||event.source!==financePopup||!event.data)return;if(event.data.type==='umn-finance-password-submit'){try{const result=await api('/api/finance/reauth/complete',{password:event.data.password});financePopup&&financePopup.postMessage({type:'umn-finance-password-result',ok:!!result.reauthenticated},'https://auth.api.umn.internal:8443');if(!result.reauthenticated)throw Error('Reautentificarea cu parola Owner a eșuat.');if(financePopup&&!financePopup.closed)financePopup.close();financePopup=null;if(afterAuth)afterAuth()}catch(err){financePopup&&financePopup.postMessage({type:'umn-finance-password-result',ok:false,error:err.message},'https://auth.api.umn.internal:8443');status.textContent=err.message;payButton.disabled=false}return}if(event.data.type!=='umn-hosting-2fa-login')return;try{const d=await api('/api/login/2fa/complete',{assertion:event.data.assertion});if(!d.reauthenticated)throw Error('Confirmarea UMN Auth a eșuat.');if(financePopup&&!financePopup.closed)financePopup.close();financePopup=null;if(afterAuth)afterAuth()}catch(err){status.textContent=err.message;popupNotice(financePopup,'Confirmarea UMN Auth a eșuat',err.message);payButton.disabled=false}});
</script></html>"""
PREMIUM_CHECKOUT=r"""<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN Premium · Checkout</title>
<style>*{box-sizing:border-box}body{margin:0;background:#f3f6fb;color:#142033;font:15px system-ui}.box{max-width:680px;margin:5vh auto;padding:26px;background:#fff;border-radius:18px;box-shadow:0 12px 40px #10243b18}label{display:block;margin:12px 0;font-weight:650}input,select{width:100%;padding:11px;border:1px solid #c8d2df;border-radius:8px;margin-top:5px}button{padding:13px 18px;border:0;border-radius:9px;background:#1769d2;color:white;font-weight:800;cursor:pointer}.summary{background:#edf4ff;padding:16px;border-radius:12px;line-height:1.7}.grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}@media(max-width:560px){.grid{grid-template-columns:1fr}}#status{white-space:pre-wrap;color:#9b1c1c}</style>
<main class="box"><small>UMN · SECURE SUBSCRIPTION CHECKOUT</small><h1>Confirmă UMN Premium</h1><div class="summary"><b>{{plan_label}}</b> · {{price}} RON<br>1.000.000 tokenuri AI · 40.000 mesaje · 40.000 unități de procesare lunar<br>Reportare cotă nefolosită · 40% reducere la cumpărături eligibile · Website Hosting Full inclus.</div>
<h2>Date de facturare</h2><form id="premiumPay"><label>Nume complet<input id="billName" required autocomplete="name" maxlength="120"></label><label>Adresă<input id="billStreet" required autocomplete="street-address" maxlength="160"></label><div class="grid"><label>Oraș<input id="billCity" required autocomplete="address-level2" maxlength="100"></label><label>Județ / Regiune<input id="billRegion" required autocomplete="address-level1" maxlength="100"></label><label>Cod poștal<input id="billPostal" required autocomplete="postal-code" maxlength="24"></label><label>Țară<input id="billCountry" required autocomplete="country-name" value="România" maxlength="80"></label></div>
<h2>Plată virtuală UMN Bank</h2><label>Card UMN<select id="premiumCard" required><option value="">Alege cardul UMN</option>{% for card in cards %}<option value="{{card.card_id}}">{{card.network}} •••• {{card.last4}} · {{card.holder}}</option>{% endfor %}</select></label><p>Nu introduci date bancare reale. Debitarea se face din soldul cardului virtual UMN selectat.</p><button id="payButton" type="submit">Pay Securely</button></form><p id="status" role="status" aria-live="polite"></p></main>
<script>
const csrf={{csrf|tojson}},token={{token|tojson}};let authPopup=null;
async function post(url,data){const r=await fetch(url,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(data||{}),cache:'no-store'});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d}
function finish(){premiumPay.querySelector('button').disabled=true;status.textContent='Plata a fost confirmată. UMN Premium este activ.';location.replace('https://shop.umn.internal/shop?subscription=success')}
async function charge(){try{const billing={name:billName.value,street:billStreet.value,city:billCity.value,region:billRegion.value,postal_code:billPostal.value,country:billCountry.value};const d=await post('/api/subscriptions/checkout/'+encodeURIComponent(token)+'/pay',{card_id:premiumCard.value,billing_address:billing});finish()}catch(e){status.textContent=e.message;payButton.disabled=false}}
async function beginAuth(){const popup=window.open('about:blank','umn-premium-auth','popup,width=520,height=760');if(!popup)throw Error('Permite ferestrele pop-up pentru UMN Auth.');authPopup=popup;const d=await post('/api/finance/reauth/start',{});if(d.requires_2fa){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/2fa\/login\/[A-Za-z0-9_-]{40,60}$/.test(u.pathname))throw Error('Link UMN Auth invalid.');u.searchParams.set('parent_origin',location.origin);popup.location.href=u.href;return}if(d.requires_password){const u=new URL(d.login_url||'');if(u.origin!=='https://auth.api.umn.internal:8443'||!/^\/account\/password\/login\/[A-Za-z0-9_-]{40,80}$/.test(u.pathname))throw Error('Pagina UMN Auth invalidă.');popup.location.href=u.href;return}throw Error('Reautentificarea UMN nu este disponibilă.')}
window.addEventListener('message',async event=>{if(!authPopup||event.source!==authPopup||event.origin!=='https://auth.api.umn.internal:8443'||!event.data)return;try{if(event.data.type==='umn-hosting-2fa-login'){const d=await post('/api/login/2fa/complete',{assertion:event.data.assertion});if(!d.reauthenticated)throw Error('Confirmarea 2FA a eșuat.')}else if(event.data.type==='umn-finance-password-submit'){const d=await post('/api/finance/reauth/complete',{password:event.data.password});authPopup.postMessage({type:'umn-finance-password-result',ok:!!d.reauthenticated},'https://auth.api.umn.internal:8443');if(!d.reauthenticated)throw Error('Parola Owner nu a fost acceptată.')}else return;if(!authPopup.closed)authPopup.close();authPopup=null;await charge()}catch(e){status.textContent=e.message;payButton.disabled=false}});
premiumPay.addEventListener('submit',async e=>{e.preventDefault();payButton.disabled=true;status.textContent='Se deschide UMN Auth pentru confirmarea securizată…';try{await beginAuth()}catch(e){status.textContent=e.message;payButton.disabled=false;if(authPopup&&!authPopup.closed)authPopup.close();authPopup=null}});
</script></html>"""

PROCESSING_CONTINUE=r"""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>UMN</title><style>html,body{margin:0;width:100%;height:100%;background:#fff;color:#111;font:16px Arial}body{display:flex;align-items:center;justify-content:center}</style><body>Processing...<script>
const csrf={{csrf|tojson}},token={{token|tojson}};let raw=sessionStorage.getItem('umn-checkout-'+token),payment={};try{payment=JSON.parse(raw||'{}')}catch(e){}sessionStorage.removeItem('umn-checkout-'+token);
async function run(){await new Promise(resolve=>setTimeout(resolve,5000));if(!payment.number){location.replace('https://shop.umn.internal/shop?payment=error&reason='+encodeURIComponent('Datele de plată nu au putut fi recuperate.'));return}for(let attempt=0;attempt<4;attempt++){let r,d;try{r=await fetch('/api/checkout/payment/'+encodeURIComponent(token),{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':csrf},body:JSON.stringify(payment)});d=await r.json()}catch(e){if(attempt<3){await new Promise(x=>setTimeout(x,1500));continue}location.replace('https://shop.umn.internal/shop?payment=error&reason='+encodeURIComponent('Răspunsul serviciului de plată nu a putut fi confirmat. Contactează admin@admin.umn.internal înainte de a reîncerca.'));return}if(r.ok){location.replace(d.shop_return_url||'https://shop.umn.internal/shop?payment=success');return}if(d.error==='payment_recorded_license_delivery_pending'&&attempt<3){await new Promise(x=>setTimeout(x,1500));continue}const declined=r.status===402||r.status===400||r.status===409;const state=declined?'declined':'error';location.replace('https://shop.umn.internal/shop?payment='+state+'&reason='+encodeURIComponent(d.error||'Plata nu a putut fi confirmată.'));return}}run();
</script></body></html>"""
