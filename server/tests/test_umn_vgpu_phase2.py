import unittest,time
from unittest import mock
from server import umn_vgpu_runtime as rt
class RuntimeTests(unittest.TestCase):
    def test_cpu_count_never_zero(self):
        with mock.patch.object(rt.os,"sched_getaffinity",side_effect=OSError),mock.patch.object(rt.os,"cpu_count",return_value=None):self.assertEqual(rt.cpu_count(),1)
    def test_idle_governor_has_no_executor_or_spin(self):
        g=rt.AdaptiveGovernor(max_workers=2);s=g.snapshot()
        self.assertEqual(s["state"],"idle");self.assertFalse(s["busy_waiting"]);self.assertIsNone(g._executor);g.close()
    def test_governor_lazily_starts_and_finishes(self):
        g=rt.AdaptiveGovernor(max_workers=2);self.assertEqual(g.submit(lambda:42).result(timeout=3),42)
        self.assertEqual(g.snapshot()["active_tasks"],0);g.close()
    def test_capability_report_does_not_claim_hardware_gpu(self):
        c=rt.capabilities();self.assertEqual(c["execution_device"],"cpu");self.assertFalse(c["external_gpu_providers"])
        self.assertEqual(c["graphics"]["vulkan"],"not_claimed")
    def test_benchmark_is_not_llm_tokens(self):
        try:r=rt.benchmark_ai(32,1)
        except RuntimeError:return
        self.assertIsNone(r["llm_tokens_per_second"]);self.assertGreater(r["gflops"],0)
    def test_softmax_sums_to_one(self):
        try:import numpy as np
        except ImportError:self.skipTest("numpy optional")
        self.assertTrue(np.allclose(rt.softmax([[1,2,3]]).sum(axis=-1),1.0))

class PairingHTTPTests(__import__("tornado.testing",fromlist=["AsyncHTTPTestCase"]).AsyncHTTPTestCase):
    def setUp(self):
        import tempfile
        from pathlib import Path
        import os
        self._tmp=tempfile.TemporaryDirectory()
        self._old_env={k:os.environ.get(k) for k in ("UMN_VGPU_ROOT_CA_FILE","UMN_ADMIN_TAILSCALE_IP")}
        ca=Path(self._tmp.name)/"umn-root-ca.crt"
        ca.write_text("-----BEGIN CERTIFICATE-----\\nTEST-ROOT\\n-----END CERTIFICATE-----\\n")
        os.environ["UMN_VGPU_ROOT_CA_FILE"]=str(ca)
        os.environ["UMN_ADMIN_TAILSCALE_IP"]="100.64.1.1"
        from server import umn_vgpu as v
        self.v=v;self._original_db=v.DB;v.DB=Path(self._tmp.name)/"vgpu.sqlite3"
        self._sent={}
        self._original_send=v.send_code;v.send_code=lambda email,code:self._sent.update(email=email,code=code)
        v.init_db()
        v.create_pending("pair_user","pair@example.net","correct-horse-battery")
        v.verify_signup(self._sent["email"],self._sent["code"])
        self.instance,self.enrollment,_=v.create_instance("pair_user",{"profile":"ai","purposes":["ai"]})
        self.session,self.csrf=v.create_session("pair_user")
        super().setUp()
    def tearDown(self):
        super().tearDown()
        import os
        self.v.DB=self._original_db;self.v.send_code=self._original_send
        for key,value in self._old_env.items():
            if value is None:os.environ.pop(key,None)
            else:os.environ[key]=value
        self._tmp.cleanup()
    def get_app(self):
        from tornado.web import Application
        return Application(self.v.routes(),xsrf_cookies=False)
    def test_pair_code_is_one_time_and_device_token_is_hashed(self):
        from urllib.parse import urlencode
        import json,re,secrets
        cookies=f"umn_vgpu_session={self.session}; umn_vgpu_csrf={self.csrf}"
        response=self.fetch("/vgpu/pair",method="POST",headers={"Cookie":cookies,"Content-Type":"application/x-www-form-urlencoded"},
            body=urlencode({"_csrf":self.csrf,"instance_id":self.instance}).encode())
        self.assertEqual(response.code,200)
        match=re.search(rb"vgpu pair --code ([A-Za-z0-9]{32})",response.body);self.assertIsNotNone(match)
        code=match.group(1).decode();secret=secrets.token_urlsafe(48)
        payload={"code":code,"device_secret":secret,"machine":{"python":"3.12","logical_cpus":2}}
        paired=self.fetch("/vgpu/api/pair",method="POST",headers={"Content-Type":"application/json"},body=json.dumps(payload).encode())
        self.assertEqual(paired.code,200);device=json.loads(paired.body)["device_id"]
        replay=self.fetch("/vgpu/api/pair",method="POST",headers={"Content-Type":"application/json"},body=json.dumps(payload).encode())
        self.assertEqual(replay.code,400)
        with self.v.db_connect() as db:
            row=db.execute("SELECT tokenhash FROM devices WHERE id=?",(device,)).fetchone()
        self.assertEqual(row["tokenhash"],__import__("hashlib").sha256(secret.encode()).hexdigest())
        heartbeat=self.fetch("/vgpu/api/heartbeat",method="POST",headers={"Content-Type":"application/json"},
            body=json.dumps({"device_id":device,"device_secret":secret,"machine":{}}).encode())
        self.assertEqual(heartbeat.code,200);self.assertTrue(json.loads(heartbeat.body)["ok"])

if __name__=="__main__":unittest.main()
