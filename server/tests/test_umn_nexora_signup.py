"""Regression tests for the standalone NEXORA signup service."""
import tempfile
from pathlib import Path
from tornado.testing import AsyncHTTPTestCase
from unittest.mock import patch
from server import umn_vgpu
from server.umn_nexora_signup import make_app

class StandaloneSignupTests(AsyncHTTPTestCase):
    def get_app(self):
        # The signup app registers the VGPU compatibility routes, which
        # initialize SQLite. Keep each HTTP test hermetic and never touch the
        # checkout's or a developer's persistent VGPU database.
        self._vgpu_test_dir = tempfile.TemporaryDirectory(prefix="umn-vgpu-signup-test-")
        self._vgpu_db_patch = patch.object(
            umn_vgpu, "DB", Path(self._vgpu_test_dir.name) / "vgpu.sqlite3"
        )
        self._vgpu_db_patch.start()
        return make_app()

    def tearDown(self):
        try:
            super().tearDown()
        finally:
            db_patch = getattr(self, "_vgpu_db_patch", None)
            if db_patch is not None:
                db_patch.stop()
            temp_dir = getattr(self, "_vgpu_test_dir", None)
            if temp_dir is not None:
                temp_dir.cleanup()

    def test_signup_page_and_post_are_not_jupyterhub(self):
        response=self.fetch("/nexora/sign-up")
        self.assertEqual(response.code,200)
        self.assertIn("Crează contul NEXORA.".encode("utf-8"),response.body)
        self.assertIn("Trimite codul de verificare".encode("utf-8"),response.body)
        self.assertIn(b"name='_xsrf'",response.body)
        self.assertNotIn(b"JupyterHub",response.body)
        cookie=response.headers.get_list("Set-Cookie")
        self.assertTrue(any("umn_nexora_signup_session=" in x and "HttpOnly" in x and "Secure" in x for x in cookie))
        import re, html
        token=html.unescape(re.search(rb"name='_xsrf' value='([^']+)'",response.body).group(1).decode())
        headers={"Cookie":"; ".join(x.split(";",1)[0] for x in cookie),
                 "Content-Type":"application/x-www-form-urlencoded"}
        with patch("server.umn_nexora_signup.identity.create_pending_signup",side_effect=ValueError("test validation")):
            post=self.fetch("/nexora/sign-up",method="POST",headers=headers,
                            body="_xsrf="+token+"&username=x&email=a%40b.invalid&password=not-valid-password&password_confirm=not-valid-password&terms=yes")
        self.assertEqual(post.code,400)
        self.assertIn(b"test validation",post.body)
        self.assertNotIn(b"XSRF cookie does not match",post.body)

    def test_verification_forms_share_one_browser_csrf_session(self):
        response=self.fetch("/nexora/verify-email?email=welcome%40example.invalid")
        self.assertEqual(response.code,200)
        import re, html
        tokens=re.findall(rb"name='_xsrf' value='([^']+)'",response.body)
        self.assertEqual(len(tokens),2)
        self.assertEqual(tokens[0],tokens[1])
        cookies=response.headers.get_list("Set-Cookie")
        sessions=[item for item in cookies if "umn_nexora_signup_session=" in item]
        self.assertTrue(sessions)
        values={item.split("umn_nexora_signup_session=",1)[1].split(";",1)[0] for item in sessions}
        self.assertEqual(len(values),1)

    def test_successful_verification_dispatches_welcome_email(self):
        response=self.fetch("/nexora/verify-email?email=welcome%40example.invalid")
        import re
        token=re.search(rb"name='_xsrf' value='([^']+)'",response.body).group(1).decode()
        cookies=response.headers.get_list("Set-Cookie")
        headers={"Cookie":"; ".join(item.split(";",1)[0] for item in cookies),
                 "Content-Type":"application/x-www-form-urlencoded"}
        from urllib.parse import urlencode
        with patch("server.umn_nexora_signup.identity.verify_pending_signup",return_value="welcomeuser"), \
             patch("server.umn_nexora_signup.identity.deliver_onboarding_email",return_value={"sent":True,"reason":"sent"}) as welcome:
            post=self.fetch("/nexora/verify-email",method="POST",headers=headers,
                            body=urlencode({"_xsrf":token,"email":"welcome@example.invalid","code":"A"*24}),follow_redirects=False)
        self.assertEqual(post.code,302)
        self.assertEqual(post.headers["Location"],"https://nexora.umn.internal/home")
        welcome.assert_called_once_with("welcomeuser")

    def test_post_without_token_is_rejected_by_nexora_csrf_not_jupyterhub(self):
        response=self.fetch("/nexora/sign-up",method="POST",body="username=x")
        self.assertEqual(response.code,403)
        self.assertIn(b"UMN NEXORA",response.body)
        self.assertNotIn(b"JupyterHub",response.body)

    def test_hub_routes_do_not_register_signup_handlers(self):
        from traitlets.config import Config
        from server import umn_nexora_hub
        config=Config(); umn_nexora_hub.configure(config)
        paths=[item[0] for item in config.JupyterHub.extra_handlers]
        self.assertFalse(any("sign-up" in path or "verify-email" in path or "resend-code" in path for path in paths))
        self.assertFalse(any(path == r"/home/?$" for path in paths))
        self.assertTrue(any(path == r"/nexora/?$" for path in paths))

    def test_public_home_nginx_alias_uses_unprotected_nexora_landing(self):
        from pathlib import Path
        config=Path("scripts/umn-mail-service.py").read_text(encoding="utf-8")
        self.assertIn("proxy_pass http://127.0.0.1:8000/hub/nexora;", config)
        self.assertNotIn("proxy_pass http://127.0.0.1:8000/hub/home;", config)
        self.assertIn("return 302 https://signup.api.umn.internal/nexora/sign-up;", config)

if __name__=="__main__":
    import unittest
    unittest.main()
