"""Security and utility tests for the expanded NEXORA SDK."""
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

SDK = Path(__file__).resolve().parents[2] / "nexora" / "python-sdk"
sys.path.insert(0, str(SDK))
ROOT = Path(tempfile.mkdtemp(prefix="nexora-toolkit-test-"))
os.environ["NEXORA_WORKSPACE"] = str(ROOT)

import nexora
from server.umn_nexora_pages_runtime import validate_command


class NexoraToolkitTests(unittest.TestCase):
    def test_workspace_text_and_json(self):
        nexora.workspace_write_text("sample.txt", "hello")
        self.assertEqual(nexora.workspace_read_text("sample.txt"), "hello")
        nexora.data_write_json("data.json", {"ok": True})
        self.assertEqual(nexora.data_read_json("data.json"), {"ok": True})

    def test_workspace_rejects_path_escape(self):
        with self.assertRaises(ValueError):
            nexora.workspace_path("../../etc/passwd")

    def test_zip_extraction_rejects_path_traversal(self):
        archive = nexora.workspace_path("bad.zip")
        with zipfile.ZipFile(archive, "w") as stream:
            stream.writestr("../../outside.txt", "not allowed")
        with self.assertRaises(ValueError):
            nexora.workspace_unzip("bad.zip", "extract")

    def test_workspace_hash_and_listing(self):
        nexora.workspace_write_text("nested/a.txt", "a")
        self.assertEqual(len(nexora.workspace_hash("nested/a.txt")), 64)
        self.assertIn("nested/a.txt", nexora.workspace_list(".", recursive=True))

    def test_system_run_requires_argv(self):
        result = nexora.system_run([sys.executable, "-c", "print('ok')"])
        self.assertEqual(result.stdout.strip(), "ok")
        with self.assertRaises(TypeError):
            nexora.system_run("echo unsafe")

    def test_data_jsonl_roundtrip(self):
        nexora.data_write_jsonl("rows.jsonl", [{"id": 1}, {"id": 2}])
        self.assertEqual(nexora.data_read_jsonl("rows.jsonl"), [{"id": 1}, {"id": 2}])

    def test_chunk_and_group_helpers(self):
        self.assertEqual(list(nexora.util_chunks(range(5), 2)), [[0, 1], [2, 3], [4]])
        grouped = nexora.util_group_by([{"k": "a"}, {"k": "b"}, {"k": "a"}], "k")
        self.assertEqual(len(grouped["a"]), 2)

    def test_page_command_parser(self):
        self.assertEqual(validate_command("python app.py"), ["python", "app.py"])
        self.assertEqual(validate_command(["npm", "start"]), ["npm", "start"])

    def test_page_command_parser_rejects_empty(self):
        for value in ("", [], ["python", ""]):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_command(value)


if __name__ == "__main__":
    unittest.main()
