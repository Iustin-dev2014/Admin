import ast
import hashlib
import re
import io
import json
import pathlib
import sys
import unittest
import zipfile
import subprocess
import tempfile

SERVER = pathlib.Path(__file__).resolve().parents[1]
ROOT = SERVER.parent
sys.path.insert(0, str(SERVER))
from umn_dashbird_updates import FORMAT, MARKER, inspect_package, services_for_files, _safe_repo_path


def make_package(files, extra_entries=None):
    manifest = {
        "format": FORMAT, "schema_version": 1, "version": "2.3.0",
        "title": "Test update", "summary": "A test package.",
        "improvements": ["Adds a tested change."],
        "restart_services": services_for_files(files),
        "files": {p: {"sha256": hashlib.sha256(v).hexdigest(), "size": len(v)} for p, v in files.items()},
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(MARKER, json.dumps(manifest))
        for p, data in files.items():
            z.writestr("payload/" + p, data)
        for name, data in (extra_entries or {}).items():
            z.writestr(name, data)
    return out.getvalue()


class DashbirdUpdatePackageTests(unittest.TestCase):
    def test_valid_python_update_package(self):
        source = b"VALUE = 42\n"
        result = inspect_package(make_package({"server/example.py": source}))
        self.assertEqual(result["manifest"]["version"], "2.3.0")
        self.assertEqual(result["manifest"]["restart_services"], ["admin_api"])
        self.assertEqual(result["files"]["server/example.py"], source)

    def test_accepts_outer_delivery_zip(self):
        inner = make_package({"server/example.py": b"VALUE = 42\\n"})
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("README-INSTALL.txt", "Upload the included installer ZIP.\\n")
            archive.writestr("DASHBIRD-Admin-2.3.0-UPLOAD.zip", inner)
        result = inspect_package(outer.getvalue())
        self.assertEqual(result["manifest"]["version"], "2.3.0")
        self.assertEqual(result["files"]["server/example.py"], b"VALUE = 42\\n")

    def test_rejects_unexpected_outer_delivery_entries(self):
        inner = make_package({"server/example.py": b"VALUE = 42\\n"})
        outer = io.BytesIO()
        with zipfile.ZipFile(outer, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("README-INSTALL.txt", "Read me.\\n")
            archive.writestr("DASHBIRD-Admin-2.3.0-UPLOAD.zip", inner)
            archive.writestr("unexpected.txt", "not allowed")
        with self.assertRaisesRegex(ValueError, "Missing dashbird-update.json"):
            inspect_package(outer.getvalue())

    def test_rejects_zip_slip(self):
        raw = make_package(
            {"server/example.py": b"VALUE = 42\n"},
            {"payload/../../evil.py": b"pass\n"},
        )
        with self.assertRaisesRegex(ValueError, "unsafe path"):
            inspect_package(raw)

    def test_rejects_python_syntax_error(self):
        with self.assertRaises(SyntaxError):
            inspect_package(make_package({"server/example.py": b"def broken(:\n"}))

    def test_rejects_unapproved_repository_paths(self):
        for path in ("../secrets.txt", ".github/workflows/evil.yml", "database/instances.json"):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    _safe_repo_path(path)

    def test_rejects_non_semantic_release_version(self):
        raw = make_package({"server/example.py": b"VALUE = 42\n"})
        with zipfile.ZipFile(io.BytesIO(raw), "r") as original:
            manifest = json.loads(original.read(MARKER))
            files = {"server/example.py": original.read("payload/server/example.py")}
        manifest["version"] = "latest"
        out = io.BytesIO()
        with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(MARKER, json.dumps(manifest))
            for path, data in files.items():
                z.writestr("payload/" + path, data)
        with self.assertRaisesRegex(ValueError, "version is invalid"):
            inspect_package(out.getvalue())

    def test_dashboard_inline_javascript_parses(self):
        source = (SERVER / "umn_api.py").read_text(encoding="utf-8")
        module = ast.parse(source)
        page_node = next(
            node.value for node in module.body
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "DASHBOARD_PAGE" for target in node.targets)
        )
        page = ast.literal_eval(page_node)
        page = page.replace("{{csrf}}", "csrf-token").replace("{{csrf_json}}", '"csrf-token"')
        scripts = re.findall(r"<script>(.*?)</script>", page, re.S)
        self.assertTrue(scripts, "DASHBOARD_PAGE must contain its inline JavaScript.")
        with tempfile.TemporaryDirectory() as temporary:
            script_path = pathlib.Path(temporary) / "dashboard.js"
            script_path.write_text("\n".join(scripts), encoding="utf-8")
            subprocess.run(
                ["node", "--check", str(script_path)],
                check=True, capture_output=True, text=True, timeout=30,
            )

    def test_package_builder_creates_a_valid_real_zip(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary) / "dashbird-update.zip"
            subprocess.run(
                [
                    sys.executable, str(ROOT / "scripts" / "build-dashbird-update.py"),
                    "--version", "2.4.0",
                    "--title", "Builder test",
                    "--summary", "Verifies the real package builder.",
                    "--improvement", "Creates a manifest and hashes the exact file bytes.",
                    "--file", "server/umn_dashbird_updates.py",
                    "--output", str(output),
                ],
                cwd=ROOT, check=True, capture_output=True, text=True, timeout=30,
            )
            result = inspect_package(output.read_bytes())
            self.assertEqual(result["manifest"]["version"], "2.4.0")
            self.assertIn("server/umn_dashbird_updates.py", result["files"])

    def test_corefile_maps_only_to_coredns(self):
        self.assertEqual(services_for_files(["coredns/Corefile"]), ["umn-coredns"])

    def test_ai_performance_script_maps_to_both_model_services(self):
        self.assertEqual(
            services_for_files(["scripts/umn-ai-performance.py"]),
            ["umn-llama", "umn-llama-gemma"],
        )


if __name__ == "__main__":
    unittest.main()
