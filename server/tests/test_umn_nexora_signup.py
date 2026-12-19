"""Regression tests for the standalone NEXORA signup service."""
from tornado.testing import AsyncHTTPTestCase
from unittest.mock import patch
from server.umn_nexora_signup import make_app

class StandaloneSignupTests(AsyncHTTPTestCase):
    def get_app(self):
        return make_app()

    def test_signup_page_and_post_are_not_jupyterhub(self):
        response=self.fetch("/nexora/sign-up")
        self.assertEqual(response.code,200)
        self.assertIn(b"Send verification code",response.body)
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

if __name__=="__main__":
    import unittest
    unittest.main()
