#!/usr/bin/env python3
from __future__ import annotations

import importlib.util
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE_PATH = Path(__file__).with_name("umn-actions-cache-budget.py")
SPEC = importlib.util.spec_from_file_location("umn_actions_cache_budget", MODULE_PATH)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Cannot load UMN Actions cache budget module.")
budget = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(budget)


class ActionsCacheBudgetTests(unittest.TestCase):
    def test_only_regenerable_mtx_and_buildkit_image_caches_are_pruned(self):
        self.assertTrue(budget.disposable_cache("cache-mtx3060-models-2027-01"))
        self.assertTrue(budget.disposable_cache("buildkit-scope-cache-nexora-image-2027-01"))
        self.assertFalse(budget.disposable_cache("cache-nexora-buildkit-2027-01", 600_000_000))
        self.assertTrue(budget.disposable_cache("cache-nexora-buildkit-2027-01", 600_000_001))
        self.assertFalse(budget.disposable_cache("cache-nexora-buildx-2027-01-a1b2c3", 1_000_000_000))
        self.assertTrue(budget.disposable_cache("cache-nexora-buildx-2027-01-a1b2c3", 1_000_000_001))
        self.assertFalse(budget.disposable_cache("cache-ai-llamacpp-qwen3-2027-01", 3_200_000_000))
        self.assertTrue(budget.disposable_cache("cache-ai-llamacpp-qwen3-2027-01", 3_200_000_001))
        self.assertFalse(budget.disposable_cache("cloud-Iustin-dev2014-file-user-object-v2"))

    def test_directory_size_counts_files_without_following_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "model.bin").write_bytes(b"12345")
            nested = root / "nested"
            nested.mkdir()
            (nested / "part.bin").write_bytes(b"123")
            (nested / "ignored-link").symlink_to(root / "model.bin")
            self.assertEqual(budget.directory_size([str(root)]), 8)

    def test_check_allows_cache_when_projected_usage_stays_below_budget(self):
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / "candidate.bin"
            candidate.write_bytes(b"x" * 100)
            output = Path(temp) / "github-output"
            caches = [{"key": "existing-cache", "size_in_bytes": 500}]
            with patch.object(budget, "list_caches", return_value=caches), patch.dict(
                os.environ, {"GITHUB_OUTPUT": str(output)}, clear=False
            ):
                self.assertTrue(
                    budget.check("owner/repo", "token", "new-cache", [str(candidate)], 1000, 0)
                )
            self.assertIn("allowed=true", output.read_text(encoding="utf-8"))

    def test_check_refuses_cache_that_would_cross_nine_gb(self):
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / "candidate.bin"
            candidate.write_bytes(b"x" * 100)
            caches = [{"key": "existing-cache", "size_in_bytes": budget.TOTAL_BUDGET_BYTES - 50}]
            with patch.object(budget, "list_caches", return_value=caches):
                self.assertFalse(
                    budget.check("owner/repo", "token", "new-cache", [str(candidate)], 1000, 0)
                )

    def test_check_never_attempts_to_overwrite_an_immutable_key(self):
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / "candidate.bin"
            candidate.write_bytes(b"x" * 10)
            caches = [{"key": "same-key", "ref": "refs/heads/main", "size_in_bytes": 10}]
            with patch.object(budget, "list_caches", return_value=caches):
                self.assertFalse(
                    budget.check("owner/repo", "token", "same-key", [str(candidate)], 1000, 0)
                )

    def test_per_entry_cap_is_enforced_even_when_global_budget_has_room(self):
        with tempfile.TemporaryDirectory() as temp:
            candidate = Path(temp) / "candidate.bin"
            candidate.write_bytes(b"x" * 101)
            with patch.object(budget, "list_caches", return_value=[]):
                self.assertFalse(
                    budget.check("owner/repo", "token", "oversized", [str(candidate)], 100, 0)
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
