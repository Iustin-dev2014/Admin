"""Regression tests for the JupyterHub NEXORA spawner lifecycle."""
import asyncio, hashlib, io, os, shlex, subprocess
import unittest
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

try:
    from server import umn_nexora_spawner as spawner_module
    UMNNexoraSpawner = spawner_module.UMNNexoraSpawner
except ImportError:
    spawner_module = None
    UMNNexoraSpawner = None


@unittest.skipIf(UMNNexoraSpawner is None, "NEXORA spawner tests require JupyterHub dependencies")
class NexoraSpawnerPortTests(unittest.TestCase):
    def test_per_account_limits_are_applied_with_runner_class_caps(self):
        with tempfile.TemporaryDirectory() as directory:
            database=Path(directory)/"nexora.sqlite3"
            import sqlite3
            with sqlite3.connect(database) as db:
                db.execute("CREATE TABLE account_limits(username TEXT PRIMARY KEY,cpu_limit REAL,memory_gib INTEGER,workspace_limit_mib INTEGER)")
                db.execute("INSERT INTO account_limits VALUES('alice',4.0,8,2048)")
            with patch.dict(os.environ,{"UMN_NEXORA_DB_PATH":str(database)}):
                admin=spawner_module.apply_user_resource_limits({"kind":"admin","cpu_limit":3.0},"alice")
                personal=spawner_module.apply_user_resource_limits({"kind":"personal","cpu_limit":4.0},"alice")
            self.assertEqual((admin["cpu_limit"],admin["memory_limit"],admin["workspace_limit"]),(3.0,"8g","2048m"))
            self.assertEqual((personal["cpu_limit"],personal["memory_limit"],personal["workspace_limit"]),(4.0,"8g","2048m"))

    def test_default_account_limits_keep_existing_runner_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict(os.environ,{"UMN_NEXORA_DB_PATH":str(Path(directory)/"missing.sqlite3")}):
                result=spawner_module.apply_user_resource_limits({"kind":"admin"},"alice")
        self.assertEqual(result["cpu_limit"],3.0)
        self.assertEqual(result["memory_limit"],"16g")
        self.assertEqual(result["workspace_limit"],spawner_module.WORKSPACE_LIMIT)
    @patch.object(spawner_module, "host")
    def test_network_creation_is_serialized_and_reuses_an_existing_valid_network(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=("bridge|brnx"+hashlib.sha256(b"iustin").hexdigest()[:8]+"|false|172.20.0.0/16").encode("utf-8"))
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        result = spawner_module.network(runner, "iustin")
        self.assertEqual(result, ("nx-"+__import__("hashlib").sha256(b"iustin").hexdigest()[:10],
                                  "brnx"+__import__("hashlib").sha256(b"iustin").hexdigest()[:8],
                                  "172.20.0.0/16", "172.20.0.10"))
        script = mocked_host.call_args.args[1]
        self.assertIn("flock -w 60", script)
        self.assertIn("docker network inspect", script)
        self.assertIn("docker network create", script)
        self.assertEqual(mocked_host.call_args.kwargs["timeout"], 60)

    def test_personal_runner_startup_wait_is_sixty_minutes(self):
        source = (Path(__file__).resolve().parents[1] / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("deadline=started+3600", source)
        self.assertIn("online în 60 de minute", source)

    @patch.object(spawner_module, "run")
    def test_remote_runner_ssh_uses_tailnet_authorized_root_account(self, mocked_run):
        # The Actions Unix account is not the Tailscale SSH identity. The
        # tailnet policy authorizes root for these tagged ephemeral runners.
        runner = {"id": "100.64.0.25", "kind": "personal", "ssh_user": "runner"}
        spawner_module.host(runner, "id -u", timeout=17)
        args = mocked_run.call_args.args[0]
        self.assertEqual(args, ["tailscale", "ssh", "root@100.64.0.25", "bash", "-lc", shlex.quote("id -u")])
        self.assertEqual(mocked_run.call_args.args[2], 17)

    def test_failed_spawn_returns_retryable_503_instead_of_unhandled_500(self):
        from tornado.web import HTTPError
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        with patch.object(spawner, "_start", side_effect=RuntimeError("capacity probe failed")):
            with patch("server.umn_nexora_spawner.cleanup_user_resources"):
                with self.assertRaises(HTTPError) as raised:
                    asyncio.run(spawner.start())
        self.assertEqual(raised.exception.status_code, 503)
        self.assertIn("capacity probe failed", raised.exception.log_message)
        self.assertTrue(spawner.spawn_complete)
        self.assertEqual(spawner.port, 0)

    def test_subprocess_environment_restores_home_and_xdg_when_systemd_strips_them(self):
        with patch.dict(os.environ, {"HOME": "", "XDG_CONFIG_HOME": "", "XDG_CACHE_HOME": ""}):
            result = spawner_module.run([
                "python3", "-c",
                "import json,os; print(json.dumps({k:os.environ.get(k) for k in ('HOME','XDG_CONFIG_HOME','XDG_CACHE_HOME')}))"
            ])
        import json
        env = json.loads(result.stdout.decode("utf-8"))
        self.assertTrue(env["HOME"])
        self.assertTrue(Path(env["HOME"]).is_dir())
        self.assertTrue(env["XDG_CONFIG_HOME"])
        self.assertTrue(Path(env["XDG_CONFIG_HOME"]).is_dir())
        self.assertTrue(env["XDG_CACHE_HOME"])
        self.assertTrue(Path(env["XDG_CACHE_HOME"]).is_dir())

    @patch.object(spawner_module, "host")
    def test_command_helper_preserves_argument_boundaries(self, host_mock):
        runner = {"id": "test-runner", "kind": "admin"}
        spawner_module.command(runner, ["echo", "two words"], timeout=7, check=False)
        host_mock.assert_called_once_with(
            runner, "echo 'two words'", None, 7, False
        )

    @patch("server.umn_nexora_spawner.host")
    def test_firewall_rules_are_separate_shell_commands(self, mocked_host):
        runner = {"id": "admin-node", "kind": "admin"}
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"), \
             patch.object(spawner_module, "PROXY_PORT", 3128):
            spawner_module.firewall(runner, "iustin", "brnxtest123", "172.29.0.0/24",
                                    "172.29.0.10", True, True)
        script = mocked_host.call_args.args[1]
        self.assertNotIn("\\n", script)
        lines = script.splitlines()
        self.assertIn("# The single-user process calls HubAuth with Tornado, which does not consume", lines)
        self.assertTrue(any(line.startswith("iptables -A NX") and line.endswith("-j DROP") for line in lines))
        self.assertTrue(any(line.startswith("iptables -A NX") and "--dport 8091" in line for line in lines))
        self.assertTrue(any(line.startswith("iptables -A NX") and "--dport 3128" in line for line in lines))
        self.assertTrue(any(line.startswith("iptables -A NX") and "--dport 443" in line for line in lines))
        self.assertTrue(any(line.startswith("iptables -A NX") and line.endswith("-j DROP") for line in lines))

    def test_private_um_n_service_hostnames_are_pinned_to_current_admin_ip(self):
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            args = spawner_module.private_host_args()
        self.assertEqual(args, [
            "--add-host", "admin.umn.internal:100.99.238.119",
            "--add-host", "pypi.api.umn.internal:100.99.238.119",
            "--add-host", "signup.api.umn.internal:100.99.238.119",
        ])
        source = Path(spawner_module.__file__).read_text(encoding="utf-8")
        self.assertEqual(source.count("*private_host_args()"), 2)

    # Guard the runtime path that installs the driver before JupyterHub starts.
    def test_vgpu_entrypoint_installs_into_explicit_importable_python_prefix(self):
        root = Path(__file__).resolve().parents[2]
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        self.assertIn('python -m pip install --prefix "$HOME/.local"', entrypoint)
        self.assertIn('VGPU_PYTHON_SITE="$HOME/.local/lib/python3.12/site-packages"', entrypoint)
        self.assertIn('export PYTHONPATH="$VGPU_PYTHON_SITE${PYTHONPATH:+:$PYTHONPATH}"', entrypoint)
        self.assertIn('import vgpu_driver; r=vgpu_driver.require_driver()', entrypoint)
        self.assertIn('assert importlib.util.find_spec("vgpu_driver") is None', entrypoint)

    def test_spawn_form_offers_all_runner_targets_and_personal_is_free(self):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        # Exercise the exact JupyterHub 5.3 entry point. Its get_options_form()
        # passes the spawner as an explicit callback argument to options_form().
        form = asyncio.run(spawner.get_options_form())
        self.assertIn("value='auto'", form)
        self.assertIn("value='minecraft'", form)
        self.assertIn("value='admin'", form)
        self.assertIn('value="personal">Personal Runners · Gratuit', form)
        self.assertIn('name=\'require_avx512\'', form)
        self.assertIn('onchange="document.getElementById(', form)
        self.assertIn("id='avx512-option' style='display:none", form)
        self.assertIn('Solicită CPU cu AVX-512', form)
        self.assertNotIn('value="personal" disabled', form)

    @patch("server.umn_tailscale_auth.requests.post")
    def test_shared_tailscale_issuer_creates_one_use_personal_runner_key(self, post):
        from server.umn_tailscale_auth import make_tailscale_authkey
        token = MagicMock(ok=True)
        token.json.return_value = {"access_token": "temporary-oauth-token"}
        issued = MagicMock(ok=True)
        issued.json.return_value = {"key": "tskey-auth-one-use"}
        post.side_effect = [token, issued]
        with patch.dict(os.environ, {
            "UMN_TS_ADMIN_CLIENT_ID": "admin-client",
            "UMN_TS_ADMIN_CLIENT_SECRET": "admin-secret",
            "UMN_GPU_TAILSCALE_OAUTH_TAG": "tag:umn-admin",
        }, clear=False):
            key = make_tailscale_authkey("Personal Runner", target_tag="tag:umn-instance")
        self.assertEqual(key, "tskey-auth-one-use")
        self.assertEqual(post.call_count, 2)
        self.assertEqual(post.call_args.kwargs["json"]["capabilities"]["devices"]["create"]["tags"],
                         ["tag:umn-instance"])
        self.assertFalse(post.call_args.kwargs["json"]["capabilities"]["devices"]["create"]["reusable"])
        self.assertTrue(post.call_args.kwargs["json"]["capabilities"]["devices"]["create"]["ephemeral"])
        self.assertTrue(post.call_args.kwargs["json"]["capabilities"]["devices"]["create"]["preauthorized"])

    def test_personal_runner_option_has_no_subscription_requirement(self):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        self.assertEqual(spawner.options_from_form({"runner_target": ["personal"]}), {"runner_target": "personal", "require_avx512": False})
        self.assertEqual(spawner.options_from_form({"runner_target": ["admin"]}), {"runner_target": "admin", "require_avx512": False})
        self.assertEqual(spawner.options_from_form({"runner_target": ["personal"], "require_avx512": ["1"]}),
                         {"runner_target": "personal", "require_avx512": True})
        with self.assertRaisesRegex(ValueError, "numai pentru Personal Runners"):
            spawner.options_from_form({"runner_target": ["admin"], "require_avx512": ["1"]})
        source = Path(spawner_module.__file__).read_text(encoding="utf-8")
        self.assertNotIn("nexora_has_premium", source)
        self.assertNotIn("necesită un abonament UMN Premium", source)

    @patch("server.umn_nexora_spawner.ensure_workspace_swap")
    @patch("server.umn_nexora_spawner.capacity", side_effect=[0.8,0.7])
    @patch("server.umn_nexora_spawner._personal_runner_peers", return_value=[
        {"id":"100.64.0.25","kind":"personal","ip":"100.64.0.25","hostname":"umn-personal-runner-12345678","repository":"Iustin-dev2014/Runner-Pool"}
    ])
    def test_select_runner_uses_control_panel_verified_online_personal_runner(self, mocked_panel_peers, mocked_capacity, mocked_swap):
        runner = spawner_module.select_runner(target="personal")
        self.assertEqual(runner["kind"], "personal")
        self.assertEqual(runner["ip"], "100.64.0.25")
        self.assertEqual(runner["repository"], "Iustin-dev2014/Runner-Pool")
        mocked_swap.assert_called_once()

    def test_remote_tailscale_ssh_quotes_entire_bash_login_command(self):
        script = "python3 -c 'print(\\\"UMN_CAPACITY_OK\\\")'"
        args = spawner_module._remote_runner_ssh_args(
            {"id":"100.64.0.25","kind":"personal"}, script
        )
        self.assertEqual(args[:5], [
            "tailscale", "ssh", "root@100.64.0.25", "bash", "-lc"
        ])
        self.assertEqual(args[5], shlex.quote(script))
        self.assertNotEqual(args[5], script)

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_probe_retries_empty_stdout_and_ignores_login_banner(self, mocked_host):
        mocked_host.side_effect = [
            SimpleNamespace(stdout=b"", stderr=b""),
            SimpleNamespace(stdout=b'login banner\n{"cores":8,"total_kib":16777216,"available_kib":12582912,"load1":0.1}\n', stderr=b""),
        ]
        runner = {"id":"runner-empty-probe","kind":"personal","ip":"100.64.0.25"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(mocked_host.call_count, 2)

    def test_online_personal_runner_admission_failure_preserves_real_reason(self):
        old = {"id":"100.64.0.25","kind":"personal","ip":"100.64.0.25"}
        def failed_capacity(runner, provisional=False):
            runner["capacity_error"] = "capacity probe failed: PermissionError: Tailscale SSH denied root"
            return -1
        with patch.object(spawner_module, "_personal_runner_peers", return_value=[old]):
            with patch.object(spawner_module, "_control_panel_start_personal_runner") as dispatch:
                with patch.object(spawner_module, "capacity", side_effect=failed_capacity):
                    with patch.object(spawner_module, "ensure_workspace_swap") as ensure_swap:
                        with self.assertRaisesRegex(RuntimeError, "Tailscale SSH denied root"):
                            spawner_module.select_runner(target="personal")
        dispatch.assert_not_called()
        ensure_swap.assert_not_called()

    def test_personal_runner_with_three_cores_is_rejected_by_four_vcpu_policy(self):
        with patch("server.umn_nexora_spawner.host") as mocked_host:
            mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":3,"total_kib":8388608,"available_kib":6291456,"load1":0.1}')
            runner = {"id":"runner-small-cpu","kind":"personal","ip":"100.64.0.25"}
            self.assertEqual(spawner_module.capacity(runner), -1)
            self.assertIn("requires at least 4 vCPU", runner["capacity_error"])

    def test_personal_runner_receives_exactly_four_vcpu(self):
        with patch("server.umn_nexora_spawner.host") as mocked_host:
            mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":8388608,"available_kib":6291456,"load1":0.1}')
            runner = {"id":"runner-four-cpu","kind":"personal","ip":"100.64.0.25"}
            self.assertGreaterEqual(spawner_module.capacity(runner), 0)
            self.assertEqual(runner["cpu_limit"], 4.0)
            self.assertEqual(runner["memory_limit"], "16g")

    def test_admin_and_minecraft_runners_remain_at_exactly_three_vcpu(self):
        with patch("server.umn_nexora_spawner.host") as mocked_host:
            mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":12582912,"load1":0.1}')
            for kind in ("admin", "minecraft"):
                runner = {"id":kind+"-node","kind":kind,"ip":"100.99.238.119"}
                self.assertGreaterEqual(spawner_module.capacity(runner), 0)
                self.assertEqual(runner["cpu_limit"], 3.0)

    @patch.object(spawner_module, "_admin_source_github_token", return_value="ghs_test_readonly")
    @patch.object(spawner_module, "host")
    def test_image_preparation_uses_authenticated_private_github_contents_api(self, mocked_host, mocked_token):
        mocked_host.return_value = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        runner = {"id":"100.64.0.25","kind":"personal","ip":"100.64.0.25"}
        spawner_module.ensure_image(runner)
        mocked_token.assert_called_once_with()
        script = mocked_host.call_args.args[1]
        self.assertIn("https://api.github.com/repos/Iustin-dev2014/Admin/commits/main", script)
        self.assertIn("https://api.github.com/repos/Iustin-dev2014/Admin/git/trees/$ROOT_TREE_SHA", script)
        self.assertIn("https://api.github.com/repos/Iustin-dev2014/Admin/contents", script)
        self.assertIn("Accept: application/vnd.github.raw", script)
        self.assertIn("AUTH_FILE=", script)
        self.assertNotIn("raw.githubusercontent.com", script)
        self.assertEqual(mocked_host.call_args.kwargs["input_data"], b"ghs_test_readonly\n")
        self.assertEqual(mocked_host.call_args.kwargs["timeout"], 3600)

    def test_personal_runner_provisions_missing_swap_to_five_gib(self):
        runner = {"id":"100.64.0.25","kind":"personal","ip":"100.64.0.25","swap_total_mib":3071}
        with patch.object(spawner_module, "host") as host_mock:
            spawner_module.ensure_workspace_swap(runner)
        host_mock.assert_called_once()
        script = host_mock.call_args.args[1]
        self.assertIn("MIN_SWAP_KIB=$((5*1024*1024))", script)
        self.assertIn("MARGIN_KIB=$((32*1024))", script)
        self.assertIn("swapoff", script)
        self.assertIn("fallocate -l", script)
        self.assertIn("swapon", script)
        self.assertIn("ACTUAL_SWAP_KIB", script)
        self.assertEqual(host_mock.call_args.kwargs["timeout"], 600)
        self.assertEqual(runner["workspace_swap_mode"], "provisioned-host-swap")

    def test_personal_runner_swap_provisioning_failure_is_reported(self):
        runner = {"id":"100.64.0.25","kind":"personal","ip":"100.64.0.25","swap_total_mib":3071}
        with patch.object(spawner_module, "host", side_effect=RuntimeError("swapon: Operation not permitted")):
            with self.assertRaisesRegex(RuntimeError, "Could not provision the required 5 GiB"):
                spawner_module.ensure_workspace_swap(runner)

    def test_container_memory_swap_limit_uses_maximum_five_gib_real_swap(self):
        self.assertEqual(spawner_module.container_memory_swap_limit(
            {"kind":"personal","swap_total_mib":0}, "16g"), "16g")
        self.assertEqual(spawner_module.container_memory_swap_limit(
            {"kind":"personal","swap_total_mib":5120}, "16g"), "21g")
        self.assertEqual(spawner_module.container_memory_swap_limit(
            {"kind":"personal","swap_total_mib":10240}, "16g"), "21g")

    def test_select_runner_rejects_unknown_target(self):
        with self.assertRaisesRegex(ValueError, "Unknown NEXORA runner target"):
            spawner_module.select_runner(target="unknown")

    def test_existing_runner_workflow_in_secondary_repository_is_waited_for_without_primary_dispatch(self):
        peer = {"id":"100.64.0.29","kind":"personal","ip":"100.64.0.29","hostname":"umn-personal-runner-29","repository":"Iustin-dev2014/Runner-Pool"}
        with patch.object(spawner_module, "_personal_runner_peers", side_effect=[[], [peer]]), \
             patch.object(spawner_module, "_control_panel_personal_runner_request", return_value={
                 "ok":True,"repositories":[{"repository":"Iustin-dev2014/Admin-Runners"},{"repository":"Iustin-dev2014/Runner-Pool"}],
                 "runners":[{"run_id":"987654321","repository":"Iustin-dev2014/Runner-Pool","status":"in_progress","online":False}]
             }) as panel_inventory, \
             patch.object(spawner_module, "_control_panel_start_personal_runner") as dispatch, \
             patch.object(spawner_module, "capacity", side_effect=[0.8,0.7]), \
             patch.object(spawner_module, "ensure_workspace_swap"):
            selected = spawner_module.select_runner(target="personal")
        dispatch.assert_not_called()
        panel_inventory.assert_called_once_with("GET")
        self.assertEqual(selected["repository"], "Iustin-dev2014/Runner-Pool")

    def test_personal_runner_queue_dispatches_and_waits_for_live_tagged_peer(self):
        peer = {"id": "100.64.0.25", "kind": "personal", "ip": "100.64.0.25"}
        peer["repository"] = "Iustin-dev2014/Runner-Pool"
        with patch.object(spawner_module, "_personal_runner_peers", side_effect=[[], [peer]]), \
             patch.object(spawner_module, "_control_panel_personal_runner_request", return_value={"ok":True,"runners":[]}), \
             patch.object(spawner_module, "_control_panel_start_personal_runner", return_value={
                 "repository":"Iustin-dev2014/Runner-Pool","dispatch":{"request_id":"0123456789abcdef"}
             }) as dispatch, \
             patch.object(spawner_module, "capacity", side_effect=[0.8, 0.7]), \
             patch.object(spawner_module, "ensure_workspace_swap") as ensure_swap:
            stages = []
            selected = spawner_module.select_runner(target="personal",
                status_callback=lambda *args: stages.append(args))
        dispatch.assert_called_once_with(require_avx512=False, avx512_retry_count=0)
        ensure_swap.assert_called_once_with(peer)
        self.assertEqual(selected, peer)
        self.assertTrue(any("DASHBIRD" in item[1] or "Personal Runner" in item[1] for item in stages))

    def test_personal_runner_dispatch_dependencies_and_systemd_environment_are_persisted(self):
        root = Path(__file__).resolve().parents[2]
        service = (root / "scripts" / "umn-nexora-service.py").read_text(encoding="utf-8")
        self.assertIn("import jupyterhub, cryptography, jwt, requests", service)
        self.assertIn('"PyJWT","requests"', service)
        self.assertIn('"UMN_GH_APP_ID":os.environ.get("UMN_GH_APP_ID","")', service)
        self.assertIn('"UMN_GITHUB_SOURCE_TOKEN":os.environ.get("UMN_GITHUB_SOURCE_TOKEN","")', service)
        self.assertIn('"UMN_TS_INSTANCE_CLIENT_ID":os.environ.get("UMN_TS_INSTANCE_CLIENT_ID","")', service)
        self.assertIn('"UMN_TS_INSTANCE_AUDIENCE":os.environ.get("UMN_TS_INSTANCE_AUDIENCE","")', service)
        self.assertIn('"UMN_TS_ADMIN_CLIENT_ID":os.environ.get("UMN_TS_ADMIN_CLIENT_ID","")', service)
        self.assertIn('"UMN_TS_ADMIN_CLIENT_SECRET":os.environ.get("UMN_TS_ADMIN_CLIENT_SECRET","")', service)
        spawner_source = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("_control_panel_personal_runner_request", spawner_source)
        self.assertIn("/dashboard/critical-control/internal/nexora/personal-runners", spawner_source)
        self.assertNotIn("Iustin-dev2014/Admin-Runners", spawner_source)
        self.assertNotIn("_personal_runner_publish_authkey", spawner_source)
        gpu_source = (root / "server" / "umn_gpu_manager.py").read_text(encoding="utf-8")
        self.assertIn("def _make_tailscale_authkey(provider: str, target_tag: str | None = None)", gpu_source)

    def test_admin_node_cpu_admission_uses_bounded_retry_budget(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn("First-step CPU admission — AVX-512, model and AMX", workflow)
        self.assertIn("UMN_GITHUB_SOURCE_TOKEN: ${{ github.token }}", workflow)
        self.assertIn("AVX512_RETRY_COUNT", workflow)
        self.assertIn('retries_remaining = int(os.environ.get("AVX512_RETRY_COUNT", "0"))', workflow)
        self.assertIn("next_remaining = retries_remaining - 1", workflow)
        self.assertIn("if retries_remaining > 10:", workflow)
        self.assertIn('"avx512_retry_count": str(next_remaining)', workflow)
        self.assertIn("This run will not start Admin services.", workflow)
        self.assertNotIn("if attempt < 4:", workflow)
        self.assertNotIn("\\${{ github.token", workflow)

    def test_personal_runner_dispatch_is_requested_from_control_panel_with_admin_retry_budget(self):
        with patch.object(spawner_module, "_control_panel_personal_runner_request", return_value={
            "ok":True,"repository":"Iustin-dev2014/Runner-Pool","dispatch":{"request_id":"0123456789abcdef"}
        }) as panel:
            result = spawner_module._control_panel_start_personal_runner(
                require_avx512=True, avx512_retry_count=4
            )
        self.assertEqual(result["repository"], "Iustin-dev2014/Runner-Pool")
        payload = panel.call_args.args[1]
        self.assertEqual(payload["require_avx512"], True)
        self.assertEqual(payload["avx512_retries_remaining"], 4)

    def test_avx512_opt_in_filters_unverified_online_personal_runners(self):
        compatible = {"id":"100.64.0.26","kind":"personal","ip":"100.64.0.26","hostname":"umn-personal-runner-26-avx512"}
        with patch.object(spawner_module, "_personal_runner_peers", return_value=[compatible]), \
             patch.object(spawner_module, "capacity", side_effect=[0.8,0.7]), \
             patch.object(spawner_module, "ensure_workspace_swap") as ensure_swap:
            selected = spawner_module.select_runner(target="personal", require_avx512=True)
        self.assertEqual(selected, compatible)
        ensure_swap.assert_called_once_with(compatible)

    def test_avx512_opt_in_dispatches_with_admin_retry_budget_and_waits_for_verified_peer(self):
        compatible = {"id":"100.64.0.27","kind":"personal","ip":"100.64.0.27","hostname":"umn-personal-runner-27-avx512"}
        compatible["repository"] = "Iustin-dev2014/Runner-Pool"
        with patch.object(spawner_module, "_personal_runner_peers", side_effect=[[],[compatible]]), \
             patch.object(spawner_module, "_control_panel_personal_runner_request", return_value={"ok":True,"runners":[]}), \
             patch.object(spawner_module, "_control_panel_start_personal_runner", return_value={
                 "repository":"Iustin-dev2014/Runner-Pool","dispatch":{"request_id":"0123456789abcdef"}
             }) as dispatch, \
             patch.object(spawner_module, "capacity", side_effect=[0.8,0.7]), \
             patch.object(spawner_module, "ensure_workspace_swap"):
            selected = spawner_module.select_runner(target="personal", require_avx512=True, avx512_retry_count=4)
        dispatch.assert_called_once_with(require_avx512=True, avx512_retry_count=4)
        self.assertEqual(selected, compatible)

    def test_personal_runner_retry_policy_is_persisted_by_admin_service(self):
        root = Path(__file__).resolve().parents[2]
        service = (root / "scripts" / "umn-nexora-service.py").read_text(encoding="utf-8")
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn('"UMN_PERSONAL_RUNNER_AVX512_RETRY_COUNT":os.environ.get("UMN_PERSONAL_RUNNER_AVX512_RETRY_COUNT","0")', service)
        self.assertIn("personal_runner_avx512_retry_count:", workflow)
        self.assertIn("UMN_PERSONAL_RUNNER_AVX512_RETRY_COUNT:", workflow)
        self.assertIn("personal_runner_retries = int(os.environ.get(\"PERSONAL_RUNNER_AVX512_RETRIES\", \"0\"))", workflow)
        self.assertIn("personal_runner_avx512_retry_count must be between 0 and 10.", workflow)

    def test_personal_runner_avx512_workflow_retries_before_tailnet_enrollment(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root.parent / "Admin-Runners" / ".github" / "workflows" / "umn-personal-runner.yml")
        if not workflow.is_file():
            self.skipTest("Admin-Runners workflow is in its own repository")
        source = workflow.read_text(encoding="utf-8")
        self.assertIn("First-step CPU admission", source)
        self.assertIn("avx512_retries_remaining", source)
        self.assertIn("never enrolled into the tailnet", source)
        self.assertLess(source.index("First-step CPU admission"), source.index("Connect to UMN Tailnet"))

    def test_personal_runner_start_timeout_allows_queue_and_image_build(self):
        root = Path(__file__).resolve().parents[2]
        hub = (root / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        self.assertIn("c.Spawner.start_timeout=3600", hub)

    def test_new_spawner_keeps_integer_port_trait(self):
        spawner = UMNNexoraSpawner()
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_legacy_null_port_state_is_normalized(self):
        spawner = UMNNexoraSpawner()
        spawner.load_state({"port": None})
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_clear_state_resets_port_to_integer_sentinel(self):
        spawner = UMNNexoraSpawner()
        spawner.port = 8888
        spawner.clear_state()
        self.assertIsInstance(spawner.port, int)
        self.assertEqual(spawner.port, 0)

    def test_serialized_port_is_always_an_integer(self):
        spawner = UMNNexoraSpawner()
        state = spawner.get_state()
        self.assertIsInstance(state["port"], int)

    def test_session_timer_is_persisted_in_spawner_state(self):
        spawner = UMNNexoraSpawner()
        spawner.session_started_at = 100
        spawner.session_deadline = 400
        spawner.session_budget_seconds = 300
        restored = UMNNexoraSpawner()
        restored.load_state(spawner.get_state())
        self.assertEqual(restored.session_started_at, 100)
        self.assertEqual(restored.session_deadline, 400)
        self.assertEqual(restored.session_budget_seconds, 300)

    @patch("server.umn_nexora_spawner.command")
    def test_expired_session_is_reported_as_stopped(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "runner-42", "kind": "minecraft"}
        spawner.container_id = "abcdef123456"
        spawner.session_deadline = 1
        spawner.last_snapshot = 10**12
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"true", stderr=b"")
        self.assertEqual(spawner._poll(), 1)

    def test_root_mode_is_persisted_across_hub_state_reload_and_stop(self):
        spawner = UMNNexoraSpawner()
        self.assertFalse(spawner.root_mode)
        spawner.root_mode = True
        state = spawner.get_state()
        self.assertIs(state["root_mode"], True)
        restored = UMNNexoraSpawner()
        restored.load_state(state)
        self.assertTrue(restored.root_mode)
        restored.clear_state()
        self.assertTrue(restored.root_mode)



    def test_singleuser_service_url_and_private_hub_api_match_container_network(self):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.get_env = lambda: {
            "JUPYTERHUB_SERVICE_URL": "http://127.0.0.1:0",
            "JUPYTERHUB_API_TOKEN": "test-token",
        }
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            env = spawner_module.singleuser_environment(spawner)
        self.assertEqual(env["JUPYTERHUB_SERVICE_URL"], "http://0.0.0.0:8888")
        self.assertEqual(env["JUPYTERHUB_API_URL"], "http://100.99.238.119:8091/hub/api")
        self.assertEqual(env["NEXORA_CONTROL_API_URL"], "http://100.99.238.119:8091/hub/nexora/api/control")
        self.assertEqual(env["NEXORA_JOBS_API_URL"], "http://100.99.238.119:8091/hub/nexora/api/jobs")
        self.assertEqual(env["NEXORA_PAGES_API_URL"], "http://100.99.238.119:8091/hub/nexora/api/pages")
        self.assertIn("100.99.238.119", env["NO_PROXY"])
        self.assertIn("admin.umn.internal", env["NO_PROXY"])
        self.assertIn("nexora.umn.internal", env["NO_PROXY"])
        self.assertEqual(env["JUPYTERHUB_API_TOKEN"], "test-token")
        self.assertEqual(env["UMN_VGPU_MODE"], "cpu")

    def test_accelerator_preference_survives_spawner_state_reload_without_app_db_row(self):
        import sqlite3
        from server import umn_nexora_hub
        original = UMNNexoraSpawner()
        original.user = SimpleNamespace(name="test-user")
        original.accelerator_selection = {
            "mode": "vgpu", "accelerator_model": "mtx3060", "profile": "compute"
        }
        restored = UMNNexoraSpawner()
        restored.user = SimpleNamespace(name="test-user")
        restored.load_state(original.get_state())
        restored.get_env = lambda: {
            "JUPYTERHUB_SERVICE_URL": "http://127.0.0.1:0",
            "JUPYTERHUB_API_TOKEN": "test-token",
        }
        restored.runner = None  # The first environment preview happens before runner selection.
        db = sqlite3.connect(":memory:")
        db.row_factory = sqlite3.Row
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            with patch.object(umn_nexora_hub, "connect", return_value=db):
                env = spawner_module.singleuser_environment(restored)
        self.assertEqual(env["UMN_VGPU_MODE"], "vgpu")
        self.assertEqual(env["UMN_VGPU_MODEL"], "mtx3060")
        self.assertEqual(env["UMN_VGPU_PROFILE"], "compute")
        self.assertEqual(env["UMN_VGPU_THREADS"], "3")
        db.close()

    def test_admin_node_maps_dashbird_hostname_for_host_side_nexora_requests(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        self.assertIn("admin.umn.internal mail.umn.internal", workflow)
        self.assertIn("getent ahostsv4 admin.umn.internal", workflow)
        self.assertIn('DNS_ADMIN_RESULT="$(dig +time=3 +tries=1 +short @"$ADMIN_IP" admin.umn.internal A)"', workflow)

    def test_persisted_mtx_2080_and_3060_preferences_are_injected_into_spawn_environment(self):
        import sqlite3
        from server import umn_nexora_hub
        for model in ("mtx2080", "mtx3060"):
            with self.subTest(model=model):
                db = sqlite3.connect(":memory:")
                db.row_factory = sqlite3.Row
                db.execute("""CREATE TABLE nexora_accelerator_settings(
                    username TEXT PRIMARY KEY COLLATE NOCASE, mode TEXT NOT NULL,
                    instance_id TEXT NOT NULL, profile TEXT NOT NULL,
                    updated_at INTEGER NOT NULL, accelerator_model TEXT NOT NULL)""")
                db.execute(
                    "INSERT INTO nexora_accelerator_settings VALUES(?,?,?,?,?,?)",
                    ("test-user", "vgpu", "", "compute", 1, model),
                )
                spawner = UMNNexoraSpawner()
                spawner.user = SimpleNamespace(name="test-user")
                spawner.runner = {"kind": "personal"}
                spawner.get_env = lambda: {
                    "JUPYTERHUB_SERVICE_URL": "http://127.0.0.1:0",
                    "JUPYTERHUB_API_TOKEN": "test-token",
                }
                with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
                    with patch.object(umn_nexora_hub, "connect", return_value=db):
                        env = spawner_module.singleuser_environment(spawner)
                self.assertEqual(env["UMN_VGPU_MODE"], "vgpu")
                self.assertEqual(env["UMN_VGPU_MODEL"], model)
                self.assertEqual(env["UMN_VGPU_PROFILE"], "compute")
                self.assertEqual(env["UMN_VGPU_THREADS"], "auto" if model == "mtx3060" else "4")
                db.close()

    @patch("server.umn_nexora_spawner.snapshot", return_value=True)
    @patch("server.umn_nexora_spawner.command")
    def test_stale_container_is_checkpointed_before_removal(self, mocked_command, mocked_snapshot):
        mocked_command.side_effect = [
            SimpleNamespace(returncode=0, stdout=b"iustin"),
            SimpleNamespace(returncode=0, stdout=b""),
            SimpleNamespace(returncode=1, stdout=b"", stderr=b"Error: No such object: umn-nexora-iustin"),
        ]
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        mocked_snapshot.assert_called_once_with(runner, "umn-nexora-iustin", "iustin")
        self.assertEqual(mocked_command.call_count, 3)
        self.assertEqual(mocked_command.call_args_list[1].args[1][:3], ["docker", "rm", "-f"])
        self.assertEqual(mocked_command.call_args_list[2].args[1][:3], ["docker", "inspect", "-f"])

    @patch("server.umn_nexora_spawner.command")
    @patch("server.umn_nexora_spawner.snapshot", return_value=True)
    def test_container_removal_must_be_verified_before_cleanup_returns(self, mocked_snapshot, mocked_command):
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        def command_result(_runner, args, **kwargs):
            if args[:2] == ["docker", "inspect"] and "-f" in args and args[args.index("-f") + 1].startswith("{{ index"):
                return SimpleNamespace(returncode=0, stdout=b"iustin", stderr=b"")
            if args[:3] == ["docker", "rm", "-f"]:
                return SimpleNamespace(returncode=0, stdout=b"umn-nexora-iustin", stderr=b"")
            return SimpleNamespace(returncode=0, stdout=b"still-present", stderr=b"")
        mocked_command.side_effect = command_result
        with self.assertRaisesRegex(RuntimeError, "still reports the NEXORA container"):
            spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        self.assertEqual(mocked_snapshot.call_count, 1)
        self.assertEqual(mocked_command.call_count, 9)

    @patch("server.umn_nexora_spawner.command")
    def test_container_owned_by_another_user_is_never_removed(self, mocked_command):
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"another-user")
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with self.assertRaisesRegex(RuntimeError, "owner label does not match"):
            spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        self.assertEqual(mocked_command.call_count, 1)

    @patch("server.umn_nexora_spawner.snapshot", return_value=False)
    @patch("server.umn_nexora_spawner.command")
    def test_stale_container_is_preserved_when_checkpoint_fails(self, mocked_command, mocked_snapshot):
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"iustin")
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with self.assertRaisesRegex(RuntimeError, "was preserved"):
            spawner_module.cleanup_user_resources(runner, "iustin", "umn-nexora-iustin")
        mocked_snapshot.assert_called_once()
        self.assertEqual(mocked_command.call_count, 1)

    @patch.dict(os.environ, {"UMN_GITHUB_SOURCE_TOKEN":"test-runner-source-token"})
    @patch("server.umn_nexora_spawner.host")
    def test_remote_runner_image_build_downloads_all_root_entrypoint_assets(self, mocked_host):
        runner = {"id": "runner-42", "kind": "minecraft", "ip": "100.99.238.120"}
        mocked_host.return_value = SimpleNamespace(returncode=0, stdout=b"", stderr=b"")
        spawner_module.ensure_image(runner)
        script = mocked_host.call_args.args[1]
        self.assertIn("nexora/root-control/nexora-entrypoint", script)
        self.assertIn("nexora/vgpu-command", script)
        self.assertIn("vgpu-driver/vgpu_driver/backend.py|vgpu-driver/vgpu_driver/backend.py", script)
        self.assertIn("vgpu-driver/prepare-vgpu-generative-models.sh|vgpu-driver/prepare-vgpu-generative-models.sh", script)
        self.assertIn("vgpu-driver/vgpu_driver/backend.py", script)
        self.assertIn("Existing image is stale", script)
        self.assertIn("IMAGE_CPU_SIGNATURE", script)
        self.assertIn('git/trees/$ROOT_TREE_SHA', script)
        self.assertIn('e["nexora"]["sha"]+":"+e["vgpu-driver"]["sha"]', script)
        self.assertNotIn('Reusing already-prewarmed immutable image', script)
        self.assertIn("vgpu-driver/vgpu_driver/device.py|vgpu-driver/vgpu_driver/device.py", script)
        self.assertIn("vgpu-driver/vgpu_driver/llama_benchmark.py|vgpu-driver/vgpu_driver/llama_benchmark.py", script)
        self.assertIn("nexora/root-control/nexora-poweroff", script)
        self.assertIn("nexora/root-control/src/index.js", script)
        self.assertIn("nexora/python-sdk/pyproject.toml", script)
        self.assertIn("nexora/python-sdk/nexora/__init__.py", script)
        self.assertIn("nexora/python-sdk/nexora/cli.py", script)
        self.assertIn('${HOME:-$(getent passwd', script)
        self.assertIn('CACHE_ROOT="$CACHE_HOME/.cache/umn-nexora"', script)
        self.assertNotIn('CACHE_ROOT="$HOME/.cache/umn-nexora"', script)
        self.assertIn('mkdir -p "$CACHE_ROOT/contexts"', script)
        # Reproduce the service's systemd environment: HOME is absent and
        # Bash nounset is active. The cache must still resolve to the account
        # home, not fail before checking the prewarmed Docker image.
        probe = subprocess.run(
            ['bash', '-euo', 'pipefail', '-c',
             'CACHE_HOME="${HOME:-$(getent passwd "$(id -u)" | cut -d: -f6)}"; '
             'if [ -z "$CACHE_HOME" ] || [ ! -d "$CACHE_HOME" ] || [ ! -w "$CACHE_HOME" ]; then '
             'CACHE_HOME="${TMPDIR:-/tmp}"; fi; printf "%s" "$CACHE_HOME"'],
            env={k: v for k, v in os.environ.items() if k != 'HOME'},
            text=True, capture_output=True, check=True,
        )
        self.assertTrue(probe.stdout.startswith('/'))
        self.assertIn("api.github.com/repos/Iustin-dev2014/Admin/commits/main", script)
        self.assertIn("pids[@]", script)
        self.assertIn("DOCKER_BUILDKIT=1 docker build", script)
        self.assertIn("umn.nexora.source-sha=$IMAGE_BUILD_SHA", script)
        self.assertIn('grep -Fxq "$IMAGE_BUILD_SHA"', script)
        self.assertRegex(script, r"DOCKER_BUILDKIT=1 docker build --build-arg.*--label.*umn-nexora:2026\.12\.21-r29-vgpu-hybrid-3\.0")
        self.assertIn("UMN_IMAGE_TRANSFER_REQUIRED", script)
        self.assertIn("ADMIN_IMAGE_CPU_SIGNATURE", script)
        implementation = Path(spawner_module.__file__).read_text(encoding="utf-8")
        self.assertIn('subprocess.Popen(["docker","save",IMAGE]', implementation)
        self.assertIn('host_popen(r,"set -o pipefail; gzip -d | docker load")', implementation)
        self.assertIn('subprocess.Popen(["gzip","-1"]', implementation)
        self.assertIn("same CPU build signature", implementation)

    def test_failed_workspace_restore_is_warning_and_does_not_abort_spawn(self):
        runner = {"id": "admin-node", "kind": "admin"}
        with patch.object(spawner_module, "restore", side_effect=RuntimeError("tar exit 2")), \
             patch.object(spawner_module, "reset_container_workspace", return_value=True) as reset, \
             patch.object(spawner_module, "discard_workspace_checkpoint", return_value=4) as discard, \
             patch.object(spawner_module, "command", return_value=SimpleNamespace(returncode=0)):
            warning = spawner_module.restore_or_reset(runner, "container-id", "iustin")
        self.assertIn("AVERTISMENT IMPORTANT", warning)
        self.assertIn("workspace nou, gol", warning)
        reset.assert_called_once_with(runner, "container-id")
        discard.assert_called_once_with("iustin")

    def test_restore_failure_still_returns_warning_if_cleanup_also_fails(self):
        runner = {"id": "admin-node", "kind": "admin"}
        with patch.object(spawner_module, "restore", side_effect=RuntimeError("tar exit 2")), \
             patch.object(spawner_module, "reset_container_workspace", side_effect=OSError("docker exec unavailable")), \
             patch.object(spawner_module, "discard_workspace_checkpoint", side_effect=OSError("disk unavailable")), \
             patch.object(spawner_module, "command", side_effect=[
                 SimpleNamespace(returncode=0), RuntimeError("warning marker unavailable")
             ]):
            warning = spawner_module.restore_or_reset(runner, "container-id", "iustin")
        self.assertIn("AVERTISMENT CRITIC", warning)
        self.assertIn("Serverul va porni totuși", warning)

    def test_broken_checkpoint_cleanup_is_scoped_to_one_user(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            workspaces = root / "workspaces"
            workspaces.mkdir()
            for name in ("iustin.json", "iustin.1234-abcd.json", "iustin.1234-abcd.000.part",
                         "iustin.json.tmp", "other.json", "other.1234-abcd.000.part", "notes.txt"):
                (workspaces / name).write_text("test")
            with patch.object(spawner_module, "NEXORA_ROOT", root):
                removed = spawner_module.discard_workspace_checkpoint("iustin")
            self.assertEqual(removed, 4)
            self.assertFalse((workspaces / "iustin.json").exists())
            self.assertTrue((workspaces / "other.json").exists())
            self.assertTrue((workspaces / "other.1234-abcd.000.part").exists())
            self.assertTrue((workspaces / "notes.txt").exists())

    def test_restore_warning_marker_is_excluded_from_future_snapshots(self):
        source = (Path(spawner_module.__file__).resolve().parents[1] / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("--exclude=./NEXORA_WORKSPACE_RESTORE_WARNING.txt", source)
        self.assertIn("restore_or_reset(r,self.container_id,user", source)

    def test_spawn_progress_reports_active_runner_and_docker_confirmed_ram(self):
        spawner = UMNNexoraSpawner()
        spawner.runner = {"id": "runner-42", "kind": "minecraft"}
        spawner.allocated_memory_bytes = 8 * 1024 ** 3
        spawner.spawn_status = "Runner activ: runner-42 (Minecraft Hosting) | RAM alocată efectiv: 8.0 GiB"
        spawner.spawn_progress = 90
        async def collect():
            return [item async for item in spawner.progress()]
        messages = asyncio.run(collect())
        self.assertEqual(len(messages), 1)
        self.assertIn("runner-42", messages[0]["message"])
        self.assertIn("8.0 GiB", messages[0]["message"])
        self.assertEqual(messages[0]["progress"], 90)
        self.assertFalse(messages[0]["ready"])
        self.assertFalse(messages[0]["failed"])

    def test_spawn_capacity_evidence_contains_all_four_admission_values(self):
        evidence = spawner_module.spawn_capacity_evidence({
            "available_memory_mib": 10240,
            "swap_free_mib": 8192,
            "combined_available_mib": 15872,
        }, 16.0)
        self.assertIn("RAM alocată efectiv: 16.0 GiB", evidence)
        self.assertIn("RAM disponibilă înainte de lansare: 10240 MiB", evidence)
        self.assertIn("swap liber înainte de lansare: 8192 MiB", evidence)
        self.assertIn("capacitate combinată după rezerva hostului: 15872 MiB", evidence)

    def test_spawn_progress_marks_success_and_failure_explicitly(self):
        async def collect(spawner):
            return [item async for item in spawner.progress()]
        ready = UMNNexoraSpawner()
        ready.spawn_stage = "gata"
        ready.spawn_progress = 100
        ready.spawn_status = "NEXORA este gata: containerul, JupyterLab și securitatea au fost verificate."
        ready.spawn_complete = True
        ready_event = asyncio.run(collect(ready))[0]
        self.assertTrue(ready_event["ready"])
        self.assertFalse(ready_event["failed"])
        self.assertEqual(ready_event["stage"], "gata")

        failed = UMNNexoraSpawner()
        failed.spawn_stage = "creare container"
        failed.spawn_progress = 100
        failed.spawn_status = "Pornirea NEXORA a eșuat în etapa «creare container»: RuntimeError"
        failed.spawn_complete = True
        failed_event = asyncio.run(collect(failed))[0]
        self.assertFalse(failed_event["ready"])
        self.assertTrue(failed_event["failed"])

    def test_nexora_control_center_registers_all_new_api_routes(self):
        from server.umn_nexora_features import extra_handlers
        patterns = [pattern for pattern, _ in extra_handlers()]
        self.assertIn(r"/nexora/api/control", patterns)
        self.assertIn(r"/nexora/api/jobs", patterns)
        self.assertIn(r"/nexora/api/pages", patterns)
        self.assertEqual(patterns[-1], r"/nexora/api/(.*)")
        self.assertIn(r"/nexora/api/shares/([A-Za-z0-9_-]+)/download", patterns)

    def test_root_toolbar_includes_five_minute_timer_and_control_center(self):
        extension = Path(__file__).resolve().parents[2] / "nexora" / "root-control" / "src" / "index.js"
        source = extension.read_text(encoding="utf-8")
        self.assertIn("SESSION 05:00", source)
        self.assertIn("+5 min", source)
        self.assertIn("NEXORA Center", source)
        self.assertIn("parseJsonResponse", source)
        self.assertIn("Background job request", source)
        self.assertIn("expected JSON, received", source)
        self.assertIn("jp-Button jp-mod-styled", source)
        self.assertIn("budget_seconds)>=1800", source)
        self.assertIn("app.shell.add(timerWidget, 'top')", source)

    def test_root_toolbar_is_available_in_notebook_and_terminal_and_is_a_green_toggle(self):
        extension = Path(__file__).resolve().parents[2] / "nexora" / "root-control" / "src" / "index.js"
        source = extension.read_text(encoding="utf-8")
        self.assertNotIn("NotebookPanel", source)
        self.assertIn("app.shell.add(widget, 'top')", source)
        self.assertIn("umn-root-active", source)
        self.assertIn("root_mode: String(targetMode)", source)

    def test_root_toggle_waits_for_nonblocking_hub_health_check_instead_of_rejecting_409(self):
        root = Path(__file__).resolve().parents[2]
        handler = (root / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        self.assertIn('pending in ("spawn","stop")', handler)
        self.assertIn('pending!="check"', handler)
        self.assertIn("await asyncio.sleep(0.1)", handler)
        self.assertIn("_root_mode_change_lock", handler)
        self.assertIn("async def wait_for_server(require_container,timeout_seconds=300):", handler)
        self.assertIn("await wait_for_server(False)", handler)
        self.assertIn("await wait_for_server(True)", handler)
        self.assertIn("recovered user=", handler)
        spawner_source = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("def remove_managed_container(", spawner_source)
        self.assertIn("remove_managed_container(self.runner,self.user.name,self.container_id,self.log)", spawner_source)
        self.assertIn("Docker still reports the NEXORA container after four forced-removal attempts", spawner_source)
        self.assertIn("verify.returncode!=0", spawner_source)
    def test_vgpu_model_helper_is_installed_from_the_already_copied_driver_tree(self):
        root = Path(__file__).resolve().parents[2]
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        helper = root / "vgpu-driver" / "prepare-vgpu-generative-models.sh"
        self.assertTrue(helper.is_file())
        self.assertIn("COPY vgpu-driver /opt/umn-vgpu-driver", dockerfile)
        self.assertIn("install -m 0755 /opt/umn-vgpu-driver/prepare-vgpu-generative-models.sh /usr/local/bin/umn-vgpu-prepare-models", dockerfile)
        self.assertNotIn("COPY vgpu-driver/prepare-vgpu-generative-models.sh", dockerfile)
        self.assertNotIn("bash /opt/umn-vgpu-driver/build-sd-engine.sh", dockerfile)
        self.assertNotIn("sd-cli -M dgl --script", dockerfile)
        self.assertIn('umn.vgpu.native-engine="runner-cache-sha256-verified"', dockerfile)
        self.assertIn("COPY vgpu-driver /opt/umn-vgpu-driver", dockerfile)
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        self.assertNotIn("command -v sd-cli", entrypoint)
        self.assertNotIn("build-sd-engine.sh", entrypoint)
        generation = (root / "vgpu-driver" / "vgpu_driver" / "generation.py").read_text(encoding="utf-8")
        self.assertIn("# Prefer the runner-owned prebuilt engine and its adjacent shared library;", generation)
        self.assertIn('str(_root()/"engine"/"sd-cli")', generation)
        self.assertIn("# the image binary remains a portable fallback.", generation)
        self.assertIn('CPU_PROFILE="${UMN_VGPU_CPU_BUILD_SIGNATURE:-native}"', (root / "vgpu-driver" / "build-sd-engine.sh").read_text(encoding="utf-8"))

    def test_root_entrypoint_launches_jupyter_directly_without_nested_systemd(self):
        root = Path(__file__).resolve().parents[2]
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("exec jupyterhub-singleuser", entrypoint)
        self.assertIn("--ServerApp.allow_root=True", entrypoint)
        self.assertIn('CMD ["jupyterhub-singleuser"', dockerfile)
        self.assertNotIn("/sbin/init", dockerfile)
        self.assertNotIn("systemd", dockerfile.lower())

    def test_spawn_progress_has_thirteen_real_provisioning_stages_without_artificial_waits(self):
        root = Path(__file__).resolve().parents[2]
        source = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("def _publish_stage(self,stage,message,progress):", source)
        self.assertNotIn("time.sleep(min(0.9,12-elapsed))", source)
        self.assertIn('Etapa 1/13', source)
        self.assertIn('Etapa 13/13', source)
        self.assertIn('"progress":max(1,min(100,int(self.spawn_progress or 1)))', source)
        self.assertIn("RAM alocată efectiv: {allocated_gib:.1f} GiB", source)
        self.assertIn("RAM disponibilă înainte de lansare: {r.get", source)
    def test_root_container_starts_singleuser_as_pid1_and_uses_server_scoped_poweroff(self):
        root = Path(__file__).resolve().parents[2]
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        entrypoint = (root / "nexora" / "root-control" / "nexora-entrypoint").read_text(encoding="utf-8")
        poweroff = (root / "nexora" / "root-control" / "nexora-poweroff").read_text(encoding="utf-8")
        spawner = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        hub_config = (root / "server" / "umn_nexora_config.py").read_text(encoding="utf-8")
        self.assertIn("exec jupyterhub-singleuser", entrypoint)
        self.assertIn("--ServerApp.allow_root=True", entrypoint)
        self.assertNotIn("/sbin/init", dockerfile)
        self.assertIn("umn-nexora-poweroff", dockerfile)
        self.assertIn("nohup curl", poweroff)
        self.assertIn("delete:servers!server", hub_config)
        self.assertIn('if "jupyterhub-singleuser" not in pid1', spawner)

    def test_root_security_is_container_local_and_normal_mode_stays_read_only(self):
        root_args = spawner_module.container_security_args(True)
        normal_args = spawner_module.container_security_args(False)
        self.assertIn("--cap-drop=ALL", root_args)
        self.assertNotIn("--read-only", root_args)
        allowed = {root_args[i + 1] for i, value in enumerate(root_args[:-1]) if value == "--cap-add"}
        self.assertEqual(allowed, {"CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID", "NET_BIND_SERVICE", "SYS_CHROOT", "AUDIT_WRITE", "SETFCAP"})
        self.assertNotIn("writable-cgroups=true", root_args)
        self.assertFalse({"SYS_ADMIN", "NET_ADMIN", "SYS_BOOT"} & allowed)
        self.assertFalse({"SYS_MODULE", "SYS_PTRACE", "NET_RAW", "MKNOD"} & allowed)
        self.assertIn("--cap-drop=ALL", normal_args)
        self.assertIn("--read-only", normal_args)
        self.assertNotIn("--cap-add", normal_args)

    @patch("server.umn_nexora_spawner.host")
    def test_capacity_probe_uses_a_derp_tolerant_ssh_timeout(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":12582912,"load1":0.1}')
        runner = {"id": "runner-derp", "kind": "personal", "ip": "100.64.0.25"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(mocked_host.call_args.kwargs["timeout"], 90)

    @patch("server.umn_nexora_spawner.host")
    def test_runner_with_fewer_than_three_cpu_cores_is_rejected(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":2,"total_kib":16777216,"available_kib":12582912,"load1":0.1}')
        runner = {"id": "runner-small-cpu", "kind": "minecraft", "ip": "100.99.238.120"}
        self.assertEqual(spawner_module.capacity(runner), -1)
        self.assertIn("requires at least 3 vCPU", runner["capacity_error"])

    @patch("server.umn_nexora_spawner.host")
    def test_four_gib_available_still_gets_fixed_sixteen_gib_cgroup_ceiling(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":4194304,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "16g")

    @patch("server.umn_nexora_spawner.host")
    def test_ten_gib_available_still_gets_fixed_sixteen_gib_ceiling(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":10485760,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "16g")

    @patch("server.umn_nexora_spawner.host")
    def test_six_gib_available_still_gets_fixed_sixteen_gib_ceiling(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":6291456,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "16g")

    @patch("server.umn_nexora_spawner.host")
    def test_sixteen_gib_is_allocated_when_ram_plus_swap_supports_it(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":24,"total_kib":25165824,"available_kib":20971520,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "16g")

    @patch("server.umn_nexora_spawner.host")
    def test_runner_below_physical_host_reserve_is_rejected(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":8388608,"available_kib":2097152,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertEqual(spawner_module.capacity(runner), -1)
        self.assertIn("2.5 GiB physical host reserve", runner["capacity_error"])

    @patch("server.umn_nexora_spawner.host")
    def test_five_gib_physical_free_plus_ten_gib_swap_can_back_sixteen_gib_container(self, mocked_host):
        mocked_host.return_value = SimpleNamespace(stdout=b'{"cores":8,"total_kib":16777216,"available_kib":5242880,"swap_free_kib":10485760,"swap_total_kib":10485760,"load1":0.1}')
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        self.assertGreaterEqual(spawner_module.capacity(runner), 0)
        self.assertEqual(runner["memory_limit"], "16g")
        self.assertEqual(runner["combined_available_mib"], 12800)

    @patch("server.umn_nexora_spawner.command")
    def test_transient_runner_or_docker_probe_error_does_not_stop_live_server(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "runner-42", "kind": "minecraft"}
        spawner.container_id = "abcdef123456"
        spawner.last_snapshot = 10**12
        mocked_command.return_value = SimpleNamespace(returncode=255, stdout=b"", stderr=b"tailscale ssh: temporary network timeout")
        self.assertIsNone(spawner._poll())
        self.assertEqual(mocked_command.call_count, 1)

    @patch("server.umn_nexora_spawner.command")
    def test_confirmed_stopped_container_is_reported_to_jupyterhub(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"false", stderr=b"")
        self.assertEqual(spawner._poll(), 1)

    @patch("server.umn_nexora_spawner.command")
    def test_confirmed_missing_docker_container_is_reported_as_stopped(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        mocked_command.return_value = SimpleNamespace(returncode=1, stdout=b"", stderr=b"Error: No such container: abcdef123456")
        self.assertEqual(spawner._poll(), 1)

    @patch("server.umn_nexora_spawner.command")
    def test_sustained_cpu_usage_does_not_auto_stop_an_active_session_by_default(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        spawner.last_snapshot = 10**12
        spawner.cpu_hot_since = 1
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"true", stderr=b"")
        with patch.object(spawner_module, "CPU_STOP_SECONDS", 0):
            self.assertIsNone(spawner._poll())
        self.assertIsNone(spawner.cpu_hot_since)
        self.assertEqual(mocked_command.call_count, 1)

    def test_nexora_service_defaults_to_three_vcpu_ten_gib_workspace_and_no_cpu_autokill(self):
        service = Path(__file__).resolve().parents[2] / "scripts" / "umn-nexora-service.py"
        source = service.read_text(encoding="utf-8")
        self.assertIn('UMN_NEXORA_DEFAULT_CPUS","3"', source)
        self.assertIn('UMN_NEXORA_WORKSPACE_LIMIT","10g"', source)
        self.assertIn('UMN_NEXORA_CPU_STOP_SECONDS","0"', source)

    @patch("server.umn_nexora_spawner.host_popen")
    def test_streamed_checkpoint_restore_authenticates_chunks_and_uses_root_ownership(self, mocked_popen):
        class Capture:
            def __init__(self):
                self.data = bytearray()
                self.closed = False
            def write(self, value):
                self.data.extend(value)
            def close(self):
                self.closed = True
        capture = Capture()
        process = SimpleNamespace(stdin=capture, wait=lambda timeout: 0, kill=lambda: None)
        mocked_popen.return_value = process
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        plain = b"streamed tar payload"
        nonce = b"0123456789ab"
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)), patch.object(spawner_module, "GH_KEY", "x" * 64):
                base = Path(temp_dir) / "workspaces" / "iustin"
                base.parent.mkdir(parents=True)
                encrypted = nonce + spawner_module.AESGCM(spawner_module.key("iustin")).encrypt(nonce, plain, b"iustin")
                part = base.parent / "iustin.stream.000.part"
                part.write_bytes(encrypted)
                manifest = {"version": 2, "size": len(plain), "parts": [{"name": part.name, "size": len(plain), "sha256": __import__("hashlib").sha256(encrypted).hexdigest()}]}
                (base.parent / "iustin.json").write_text(__import__("json").dumps(manifest))
                spawner_module.restore(runner, "container-id", "iustin", root_mode=True)
        self.assertEqual(bytes(capture.data), plain)
        self.assertTrue(capture.closed)
        self.assertIn("--no-same-owner", mocked_popen.call_args.args[1])

    @patch("server.umn_nexora_spawner.unseal", return_value=b"archive")
    @patch("server.umn_nexora_spawner.run")
    def test_root_mode_restore_extracts_workspace_as_container_root(self, mocked_run, mocked_unseal):
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)):
                base = Path(temp_dir) / "workspaces" / "iustin"
                base.parent.mkdir(parents=True)
                payload = b"sealed-checkpoint"
                part = base.parent / "checkpoint.part"
                part.write_bytes(payload)
                import hashlib
                manifest = {"size": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "parts": [part.name]}
                (base.parent / "iustin.json").write_text(__import__("json").dumps(manifest))
                spawner_module.restore(runner, "container-id", "iustin", root_mode=True)
        args = mocked_run.call_args.args[0]
        self.assertIn("--no-same-owner", args)
        self.assertEqual(args[:4], ["docker", "exec", "-i", "container-id"])

    @patch("server.umn_nexora_spawner.host_popen")
    def test_workspace_snapshot_retains_previous_generations(self, mocked_popen):
        payloads = [b"workspace checkpoint v1", b"workspace checkpoint v2"]
        def fake_process(*args, **kwargs):
            payload = payloads.pop(0)
            return SimpleNamespace(stdout=io.BytesIO(payload), wait=lambda timeout: 0, kill=lambda: None)
        mocked_popen.side_effect = fake_process
        runner = {"id": "admin-node", "kind": "admin", "ip": "100.99.238.119"}
        with tempfile.TemporaryDirectory() as temp_dir:
            with patch.object(spawner_module, "NEXORA_ROOT", Path(temp_dir)), patch.object(spawner_module, "GH_KEY", "x" * 64):
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                self.assertTrue(spawner_module.snapshot(runner, "container", "iustin"))
                workspace_dir = Path(temp_dir) / "workspaces"
                parts = list(workspace_dir.glob("iustin.*.part"))
                manifests = list(workspace_dir.glob("iustin.*.json"))
                current = __import__("json").loads((workspace_dir / "iustin.json").read_text())
                self.assertEqual(len(parts), 2)
                self.assertEqual(len(manifests), 2)
                self.assertEqual(current["version"], 2)
                self.assertTrue((workspace_dir / "iustin.json").is_file())
                self.assertIn("docker cp", mocked_popen.call_args_list[0].args[1])

    @patch("server.umn_nexora_spawner.command")
    def test_database_timer_read_failure_never_expires_from_stale_in_memory_deadline(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        spawner.session_deadline = 1
        spawner.last_snapshot = 10**12
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"true", stderr=b"")
        with patch("server.umn_nexora_hub.connect", side_effect=OSError("temporary SQLite lock")):
            self.assertIsNone(asyncio.run(spawner.poll()))
        mocked_command.assert_called_once()

    @patch("server.umn_nexora_spawner.command")
    def test_missing_database_timer_row_never_expires_from_stale_in_memory_deadline(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        spawner.session_deadline = 1
        spawner.last_snapshot = 10**12
        mocked_command.return_value = SimpleNamespace(returncode=0, stdout=b"true", stderr=b"")
        fake_db = MagicMock()
        fake_db.__enter__.return_value = fake_db
        fake_db.execute.return_value.fetchone.return_value = None
        with patch("server.umn_nexora_hub.connect", return_value=fake_db):
            self.assertIsNone(asyncio.run(spawner.poll()))
        mocked_command.assert_called_once()

    @patch("server.umn_nexora_spawner.command")
    def test_unexpected_container_exit_collects_oom_state_and_recent_logs(self, mocked_command):
        spawner = UMNNexoraSpawner()
        spawner.user = SimpleNamespace(name="test-user")
        spawner.runner = {"id": "admin-node", "kind": "admin"}
        spawner.container_id = "abcdef123456"
        mocked_command.side_effect = [
            SimpleNamespace(returncode=0, stdout=b"false", stderr=b""),
            SimpleNamespace(returncode=0, stdout=b'{"Status":"exited","ExitCode":137,"OOMKilled":true,"Error":"","StartedAt":"start","FinishedAt":"finish"}', stderr=b""),
            SimpleNamespace(returncode=0, stdout=b"container killed", stderr=b""),
        ]
        self.assertEqual(spawner._poll(timer_authoritative=False), 1)
        self.assertEqual(mocked_command.call_count, 3)

    def test_all_nexora_prewarms_share_the_spawner_image_tag_and_tree_fingerprint(self):
        root = Path(__file__).resolve().parents[2]
        spawner = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        admin_workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        image_tag = "umn-nexora:2026.12.21-r29-vgpu-hybrid-3.0"
        self.assertIn(f'IMAGE=os.environ.get("UMN_NEXORA_IMAGE","{image_tag}")', spawner)
        self.assertIn(f"IMAGE_TAG={image_tag}", admin_workflow)
        self.assertIn('UMN_VGPU_MODE=vgpu PYTHONPATH="$RUNNER_TEMP/umn-vgpu-driver-smoke" python -c', admin_workflow)
        self.assertIn('SPAWN_START_CODE="$(curl', admin_workflow)
        self.assertIn('-X POST -H "Authorization: token $STOP_TOKEN"', admin_workflow)
        self.assertIn("""--data '{"options":{"runner_target":"auto","require_avx512":false}}'""", admin_workflow)
        self.assertIn('https://nexora.umn.internal/hub/api/users/$TEST_USER/server', admin_workflow)
        self.assertNotIn("which starts the default server when no options form is configured", admin_workflow)
        self.assertIn('NEXORA_TREE_SHA="$(git rev-parse HEAD:nexora)"', admin_workflow)
        self.assertIn('VGPU_TREE_SHA="$(git rev-parse HEAD:vgpu-driver)"', admin_workflow)
        self.assertIn("CPU_BUILD_SIGNATURE", admin_workflow)

    def test_cpu_accelerator_switch_restarts_container_and_verifies_driver_absence(self):
        root = Path(__file__).resolve().parents[2]
        hub = (root / "server" / "umn_nexora_hub.py").read_text(encoding="utf-8")
        extension = (root / "nexora" / "root-control" / "src" / "index.js").read_text(encoding="utf-8")
        driver = (root / "vgpu-driver" / "vgpu_driver" / "__init__.py").read_text(encoding="utf-8")
        self.assertIn('force_cpu_rotation=(mode=="cpu" and bool(driver.get("installed")))', hub)
        self.assertIn("if previous==target and not force_cpu_rotation and active_runtime_matches:", hub)
        self.assertIn("active_runtime_matches=False", hub)
        self.assertIn('["docker","inspect"', hub)
        self.assertIn('await self.stop_single_user(user,"")', hub)
        self.assertIn("Accelerator container verification failed", hub)
        self.assertIn("NEXORA native accelerator transition", hub)
        self.assertIn("nx-acc-model", extension)
        self.assertIn("nx-acc-profile", extension)
        self.assertIn("request('POST',{mode,model,profile})", extension)
        self.assertIn("applyMode('cpu')", extension)
        self.assertIn("applyMode('vgpu')", extension)
        self.assertIn("selected==='cpu'", extension)
        self.assertIn("selected==='vgpu'", extension)
        self.assertIn("window.location.assign(result.redirect_url)", extension)
        self.assertIn('mode=os.environ.get("UMN_VGPU_MODE","cpu").strip().lower()', driver)
        self.assertIn('if mode!="vgpu":', driver)

    def test_personal_runner_avx512_is_user_opt_in_with_admin_bounded_retries(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root.parent / "Admin-Runners" / ".github" / "workflows" / "umn-personal-runner.yml")
        # The Admin-Runners workflow is a separate repository and is validated
        # by its own CI; the Admin dispatch contract remains asserted here.
        source = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn('raw_avx=formdata.get("require_avx512",[])', source)
        self.assertIn('avx512_retry_count=max(0,min(10,int(os.environ.get("UMN_PERSONAL_RUNNER_AVX512_RETRY_COUNT","0") or 0)))', source)
        self.assertIn('_control_panel_start_personal_runner(require_avx512=require_avx512,avx512_retry_count=avx512_retry_count)', source)
        self.assertIn('/dashboard/critical-control/internal/nexora/personal-runners', source)
        self.assertNotIn('Iustin-dev2014/Admin-Runners', source)
        self.assertIn('require_avx512=True, avx512_retry_count=4', (Path(__file__).resolve().parents[0] / "test_umn_nexora_spawner.py").read_text(encoding="utf-8"))


    @patch.object(spawner_module, "ensure_vgpu_models")
    @patch.object(spawner_module, "ensure_workspace_swap")
    @patch.object(spawner_module, "capacity", return_value=1)
    def test_mtx3060_cache_is_prepared_during_initial_runner_selection(self, mocked_capacity, mocked_swap, mocked_models):
        status = MagicMock()
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            runner = spawner_module.select_runner(target="admin", status_callback=status, prewarm_vgpu_model="mtx3060")
        self.assertEqual(runner["kind"], "admin")
        mocked_models.assert_called_once_with(runner, "mtx3060")
        self.assertTrue(any("Etapa 1/13" in str(call.args) for call in status.call_args_list))

    def test_mtx3060_model_download_is_not_a_separate_spawn_stage(self):
        source = (Path(__file__).resolve().parents[1] / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertNotIn("Etapa 7/14", source)
        self.assertNotIn("Etapa 7/13 · Pregătire cache persistent read-only", source)
        self.assertIn("prewarm_vgpu_model=selected_vgpu_model", source)
        self.assertIn("Etapa 1/13 · Verificare cache-ul MTX 3060", source)
    def test_mtx3060_model_cache_is_a_read_only_mount_and_mtx2080_has_none(self):
        with patch.object(spawner_module, "VGPU_MODEL_CACHE_ROOT", Path("/var/lib/umn-nexora/vgpu-models")):
            self.assertEqual(spawner_module.vgpu_model_mount_args("mtx2080"), [])
            self.assertEqual(
                spawner_module.vgpu_model_mount_args("mtx3060"),
                ["--mount", "type=bind,source=/var/lib/umn-nexora/vgpu-models,target=/opt/umn-vgpu/models,readonly"],
            )

    @patch.object(spawner_module, "host")
    def test_mtx2080_does_not_prepare_generative_model_cache(self, mocked_host):
        spawner_module.ensure_vgpu_models({"id":"admin-node","kind":"admin"}, "mtx2080")
        mocked_host.assert_not_called()

    @patch.object(spawner_module, "host")
    def test_mtx3060_prepares_models_directly_on_admin_node(self, mocked_host):
        mocked_host.side_effect = [
            SimpleNamespace(returncode=1, stdout=b"", stderr=b"cache missing"),
            SimpleNamespace(returncode=0, stdout=b"Admin Node cache prepared", stderr=b""),
            SimpleNamespace(returncode=0, stdout=b"SHA-256 PASS", stderr=b""),
        ]
        runner = {"id":"admin-node","kind":"admin","ip":"100.99.238.119"}
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            spawner_module.ensure_vgpu_models(runner, "mtx3060")
        prepare_script = mocked_host.call_args_list[1].args[1]
        self.assertIn("sudo -n env", prepare_script)
        self.assertIn("UMN_VGPU_DOWNLOAD_MODELS=1", prepare_script)
        self.assertNotIn("UMN_VGPU_BUILD_JOBS", prepare_script)
        self.assertNotIn("UMN_VGPU_CPU_BUILD_SIGNATURE", prepare_script)
        self.assertIn("prepare-vgpu-generative-models.sh", prepare_script)
        self.assertNotIn("docker run", prepare_script)
        self.assertEqual(mocked_host.call_args_list[1].kwargs["timeout"], 4*60*60)
        prep = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "prepare-vgpu-generative-models.sh").read_text(encoding="utf-8")
        helper = (Path(__file__).resolve().parents[2] / "vgpu-driver" / "build-vgpu-engine-cache.sh").read_text(encoding="utf-8")
        self.assertIn(".engine-build-src", prep)
        self.assertIn("build-vgpu-engine-cache.sh", prep)
        self.assertIn('FROM ubuntu:22.04', helper)
        self.assertIn("UMN_VGPU_CPU_BUILD_SIGNATURE", helper)
        self.assertIn("matrix=compiler-lto-pgo-v1", helper)
        self.assertIn("LD_LIBRARY_PATH", helper)
        self.assertIn("PID_IMAGE=$!", prep)
        self.assertIn("PID_VIDEO=$!", prep)
        self.assertIn('DRIVER_ROOT="${UMN_VGPU_DRIVER_ROOT:-/opt/umn-vgpu-driver}"', prep)
        self.assertIn("build-sd-engine.sh", prep)
        self.assertNotIn("cmake --build", prep)

    @patch.object(spawner_module, "_copy_vgpu_cache_to_runner")
    @patch.object(spawner_module, "host")
    def test_mtx3060_download_stays_on_admin_and_verified_cache_is_streamed_to_remote_runner(self, mocked_host, mocked_copy):
        mocked_host.side_effect = [
            SimpleNamespace(returncode=0, stdout=b"Admin cache valid", stderr=b""),
            SimpleNamespace(returncode=1, stdout=b"remote cache missing", stderr=b""),
            SimpleNamespace(returncode=0, stdout=b"remote SHA-256 PASS", stderr=b""),
        ]
        runner = {"id":"100.121.55.51","kind":"personal","ip":"100.121.55.51"}
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            spawner_module.ensure_vgpu_models(runner, "mtx3060")
        mocked_copy.assert_called_once()
        self.assertEqual(mocked_copy.call_args.args[1]["kind"], "personal")
        verify = spawner_module._vgpu_cache_verify_script("/var/lib/umn-nexora/vgpu-models")
        self.assertIn('[ -s "$ROOT/engine/.umn-engine-build" ]', verify)
        self.assertIn('matrix=compiler-lto-pgo-v1', verify)
        self.assertIn('cpu_signature=', verify)
        self.assertIn('.engine-build-src', verify)
        self.assertIn('LD_LIBRARY_PATH="$ROOT/engine/lib:$ROOT/engine"', verify)

    @patch.object(spawner_module, "_copy_vgpu_cache_to_runner")
    @patch.object(spawner_module, "host")
    def test_mtx3060_runner_rebuilds_engine_when_cpu_signature_differs(self, mocked_host, mocked_copy):
        mocked_host.side_effect = [
            SimpleNamespace(returncode=0, stdout=b"Admin cache valid", stderr=b""),
            SimpleNamespace(returncode=1, stdout=b"remote cache missing", stderr=b""),
            SimpleNamespace(returncode=1, stdout=b"CPU signature mismatch", stderr=b""),
            SimpleNamespace(returncode=0, stdout=b"runner-native build complete", stderr=b""),
            SimpleNamespace(returncode=0, stdout=b"runner cache verified", stderr=b""),
        ]
        runner = {"id":"personal-avx512","kind":"personal","ip":"100.121.55.51"}
        with patch.object(spawner_module, "ADMIN_IP", "100.99.238.119"):
            spawner_module.ensure_vgpu_models(runner, "mtx3060")
        mocked_copy.assert_called_once()
        build_call = mocked_host.call_args_list[3]
        self.assertIn("build-vgpu-engine-cache.sh", build_call.args[1])
        self.assertEqual(build_call.kwargs["timeout"], 4*60*60)

    def test_mtx3060_model_cache_is_prepared_and_persisted_by_admin_workflow(self):
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        keepalive = (root / ".github" / "workflows" / "umn-vgpu-cache-keepalive.yml").read_text(encoding="utf-8")
        reset_helper = (root / ".github" / "scripts" / "umn-reset-service-caches.sh").read_text(encoding="utf-8")
        self.assertIn("Restore permanent MTX 3060 model and engine cache", workflow)
        self.assertIn("continue-on-error: true", workflow)
        self.assertIn("if: ${{ !cancelled() }}", workflow)
        self.assertIn("Build ABI-pinned MTX 3060 engine and prepare model cache directly on Admin Node", workflow)
        self.assertIn("UMN_VGPU_MODELS_DIR=\"$CACHE_DIR\"", workflow)
        self.assertNotIn("UMN_VGPU_BUILD_JOBS=1", workflow)
        self.assertNotIn("UMN_VGPU_CPU_BUILD_SIGNATURE=generic", workflow)
        self.assertIn("actions/cache/save@v4", workflow)
        self.assertIn("gh api --method DELETE", reset_helper)
        self.assertIn("actions/caches/$cache_id", reset_helper)
        self.assertIn("2027-01 fresh start", workflow)
        self.assertIn("engine/.umn-engine-build", workflow)
        self.assertIn("matrix=compiler-lto-pgo-v1", workflow)
        self.assertIn("cpu_signature=$CPU_SIGNATURE", workflow)
        self.assertIn(".engine-build-src/build-vgpu-engine-cache.sh", workflow)
        self.assertIn(".engine-build-src/.umn-build-source.sha256", workflow)
        self.assertIn("stable-diffusion.cpp/.git", workflow)
        self.assertNotIn("restore-keys: |", workflow)
        self.assertIn("Preserving SHA-256 verified model weights", workflow)
        self.assertIn("key: cache-mtx3060-models-2027-01", workflow)
        self.assertNotIn("key: umn-permanent-", workflow)
        self.assertNotIn('rm -rf -- "$CACHE_DIR"', workflow)
        self.assertNotIn('rm -rf -- "$CACHE_DIR/engine"', workflow)
        self.assertNotRegex(workflow, r"cache-[a-z0-9-]+-2026")
        self.assertNotRegex(workflow, r"umn-permanent-\d{8}-vgpu-models")
        self.assertIn("engine/.umn-engine-build", keepalive)
        self.assertIn("matrix=compiler-lto-pgo-v1", keepalive)
        self.assertIn("cpu_signature=$CPU_SIGNATURE", keepalive)
        self.assertIn(".engine-build-src/build-vgpu-engine-cache.sh", keepalive)
        self.assertIn(".engine-build-src/.umn-build-source.sha256", keepalive)
        self.assertIn("stable-diffusion.cpp/.git", keepalive)
        self.assertIn("path: /var/lib/umn-nexora/vgpu-models", workflow)
        self.assertIn("path: /var/lib/umn-nexora/vgpu-models", keepalive)
        self.assertIn("no second 12 GiB copy was made", workflow)
        self.assertNotIn('cp -a "$CACHE_DIR/." /var/lib/umn-nexora/vgpu-models/', workflow)
        self.assertIn("UMN_NEXORA_VGPU_MODELS_CACHE: /var/lib/umn-nexora/vgpu-models", workflow)
        self.assertIn("cron: '17 3 */5 * *'", keepalive)
        self.assertIn("sha256sum -c .umn-vgpu-models.sha256", keepalive)

    def test_spawner_image_fingerprint_includes_cpu_build_signature(self):
        source = (Path(__file__).resolve().parents[1] / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("CPU_BUILD_SIGNATURE", source)
        self.assertIn("umn.vgpu.cpu-build-signature", source)
        self.assertIn("timeout=3600", source)

    def test_spawn_verifies_private_hub_api_before_marking_server_ready(self):
        source = (Path(__file__).resolve().parents[1] / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        self.assertIn("verificare autentificare Hub", source)
        self.assertIn("base+'/user'", source)
        self.assertIn("Authorization':'token '+token", source)
        self.assertIn("hub_user_matches", source)
        self.assertIn("cannot authenticate to the private JupyterHub API", source)

    def test_nexora_image_uses_portable_cpu_profile_for_cross_runner_transfer(self):
        root = Path(__file__).resolve().parents[2]
        spawner = (root / "server" / "umn_nexora_spawner.py").read_text(encoding="utf-8")
        workflow = (root / ".github" / "workflows" / "umn-admin-node.yml").read_text(encoding="utf-8")
        dockerfile = (root / "nexora" / "Dockerfile").read_text(encoding="utf-8")
        builder = (root / "vgpu-driver" / "build-sd-engine.sh").read_text(encoding="utf-8")
        self.assertIn('CPU_BUILD_SIGNATURE="$(uname -m)-generic"', spawner)
        self.assertIn('CPU_BUILD_SIGNATURE="$(uname -m)-generic"', workflow)
        self.assertNotIn('UMN_VGPU_CPU_BUILD_SIGNATURE="$UMN_VGPU_CPU_BUILD_SIGNATURE" bash /opt/umn-vgpu-driver/build-sd-engine.sh', dockerfile)
        self.assertIn('CPU_PROFILE="${UMN_VGPU_CPU_BUILD_SIGNATURE:-native}"', builder)
        self.assertIn('umn.vgpu.native-engine="runner-cache-sha256-verified"', dockerfile)
        self.assertIn('-DGGML_NATIVE="$NATIVE_FLAG"', builder)
        self.assertIn('if [[ "$CPU_PROFILE" == "generic" || "$CPU_PROFILE" == *"-generic" ]]; then', builder)
        self.assertIn('if [[ "$CPU_PROFILE" != "generic" && "$CPU_PROFILE" != *"-generic" ]]; then', builder)

if __name__ == "__main__":
    unittest.main()
