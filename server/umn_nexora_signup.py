"""Standalone NEXORA signup endpoints, deliberately outside JupyterHub."""
from __future__ import annotations
import asyncio, hashlib, hmac, html, logging, secrets, time
from urllib.parse import urlencode
from tornado.ioloop import IOLoop
from tornado.web import Application, RequestHandler
from server import umn_nexora_hub as identity
from server import umn_vgpu

COOKIE = "umn_nexora_signup_session"
MESSAGE = b"umn-nexora-signup-xsrf-v2"

class Base(RequestHandler):
    def initialize(self):
        self.set_header("Cache-Control", "no-store, max-age=0")
        self.set_header("X-Content-Type-Options", "nosniff")
        self.set_header("Referrer-Policy", "same-origin")
    def token(self, create=False):
        # A verification page has two independent forms. Cache the newly
        # minted browser session so both hidden tokens bind to the same cookie.
        session = getattr(self, "_signup_session_value", None) or self.get_cookie(COOKIE)
        if not session or len(session) < 40:
            if not create: return None
            session = secrets.token_urlsafe(48)
            self.set_cookie(COOKIE, session, path="/", secure=True, httponly=True,
                            samesite="Lax", max_age=43200)
        self._signup_session_value = session
        return hmac.new(session.encode("ascii"), MESSAGE, hashlib.sha256).hexdigest()
    def csrf(self):
        session = self.get_cookie(COOKIE)
        supplied = self.get_body_argument("_xsrf", "")
        if not session or not supplied or not hmac.compare_digest(self.token(), supplied):
            self.set_status(403)
            self.finish("<!doctype html><meta charset=utf-8><title>NEXORA</title><h1>UMN NEXORA</h1><p>Sesiunea formularului a expirat. Reîncarcă pagina și încearcă din nou.</p>")
            return False
        return True
    def page(self, title, body):
        self.finish("<!doctype html><html lang='ro'><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>"+html.escape(title)+"</title><style>body{font:16px system-ui;background:#0b1220;color:#e5edf8;padding:24px}main{max-width:620px;margin:5vh auto;background:#132139;padding:30px;border-radius:18px}input{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;background:#091426;color:white;border:1px solid #496078;border-radius:8px}button{padding:12px 18px;background:#65d5c4;border:0;border-radius:8px;font-weight:700}</style><main><h1>UMN NEXORA</h1>"+body+"</main></html>")
    def form_token(self):
        return "<input type='hidden' name='_xsrf' value='"+self.token(create=True)+"'>"

class Health(Base):
    def get(self): self.finish("ok")

class Signup(Base):
    def get(self, message=""):
        msg="<p>"+html.escape(message)+"</p>" if message else ""
        self.page("NEXORA · Create account",msg+"<p>Crează contul NEXORA. Codul de verificare va fi trimis prin e-mail.</p><form method='post' action='/nexora/sign-up'>"+self.form_token()+"<input name='username' placeholder='Username' minlength='3' maxlength='32' required><input name='email' type='email' placeholder='Email' required><input name='password' type='password' placeholder='Password (12+ characters)' minlength='12' required><input name='password_confirm' type='password' placeholder='Confirm password' minlength='12' required><label><input style='width:auto' type='checkbox' name='terms' value='yes' required> I accept the NEXORA terms.</label><button type='submit'>Trimite codul de verificare</button></form>")
    def post(self):
        if not self.csrf(): return
        username=self.get_body_argument("username",""); email=self.get_body_argument("email","").strip().lower()
        password=self.get_body_argument("password","")
        if self.get_body_argument("terms","")!="yes" or password!=self.get_body_argument("password_confirm",""):
            self.set_status(400); return self.get("Verifică acceptarea termenilor și confirmarea parolei.")
        try: identity.create_pending_signup(username,email,password)
        except (ValueError,RuntimeError) as exc:
            self.set_status(400); return self.get(str(exc))
        self.redirect("/nexora/verify-email?"+urlencode({"email":email}))

class Verify(Base):
    def get(self):
        email=self.get_query_argument("email","")
        self.page("NEXORA · Verify email","<p>Introdu codul de 24 de caractere primit prin e-mail.</p><form method='post' action='/nexora/verify-email'>"+self.form_token()+"<input type='email' name='email' value='"+html.escape(email,quote=True)+"' required><input name='code' minlength='24' maxlength='24' pattern='[A-Za-z0-9]{24}' autocomplete='one-time-code' required><button>Verify and create account</button></form><form method='post' action='/nexora/resend-code'>"+self.form_token()+"<input type='hidden' name='email' value='"+html.escape(email,quote=True)+"'><button>Resend code</button></form>")
    async def post(self):
        if not self.csrf(): return
        email=self.get_body_argument("email",""); code=self.get_body_argument("code","")
        try: username=identity.verify_pending_signup(email,code)
        except ValueError as exc:
            self.set_status(400); self.finish("<h1>UMN NEXORA</h1><p>"+html.escape(str(exc))+"</p><a href='/nexora/verify-email?"+urlencode({"email":email})+"'>Înapoi</a>"); return
        try:
            result=await asyncio.to_thread(identity.deliver_onboarding_email,username)
            if result.get("reason")=="smtp_failed":
                logging.error("NEXORA onboarding email queued for retry after SMTP failure: %s",username)
        except Exception:
            logging.exception("NEXORA account verified, but onboarding email dispatch needs retry: %s",username)
        self.redirect("https://nexora.umn.internal/home")

class Resend(Base):
    def post(self):
        if not self.csrf(): return
        email=self.get_body_argument("email","")
        try: identity.resend_pending_signup(email)
        except (ValueError,RuntimeError) as exc:
            self.set_status(400); self.finish("<h1>UMN NEXORA</h1><p>"+html.escape(str(exc))+"</p>"); return
        self.redirect("/nexora/verify-email?"+urlencode({"email":email}))

def make_app():
    return Application([(r"/health",Health),(r"/nexora/?",Signup),(r"/nexora/sign-up",Signup),
                        (r"/nexora/verify-email",Verify),(r"/nexora/resend-code",Resend),
                        *umn_vgpu.routes()],
                       xsrf_cookies=False, cookie_secret=secrets.token_urlsafe(32),
                       max_body_size=65536, debug=False)

def main():
    identity.init_db()
    app=make_app(); app.listen(8002,address="127.0.0.1")
    print("[NEXORA signup] Standalone HTTP listener ready on 127.0.0.1:8002; no JupyterHub routing.",flush=True)
    IOLoop.current().start()

if __name__=="__main__": main()
