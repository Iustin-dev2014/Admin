#!/usr/bin/env python3
"""Enforce a conservative, free-tier GitHub Actions cache budget for this repository."""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

API_VERSION = "2022-11-28"
TOTAL_BUDGET_BYTES = 9_000_000_000
SAFETY_RESERVE_BYTES = 128 * 1024 * 1024
PERMANENT_MTX_PREFIX = "cache-mtx3060-models-"
DISPOSABLE_BUILDKIT_MARKERS = ("nexora-image", "buildkit")
KEEP_KEYS = {"cache-nexora-buildkit-2027-01"}
MAX_CACHE_ENTRY_BYTES = {
    "cache-ai-llamacpp-qwen3-2027-01": 3_200_000_000,
    "cache-ai-gemma-2027-01": 3_000_000_000,
    "cache-nexora-python-2027-01": 500_000_000,
    "cache-nexora-buildkit-2027-01": 600_000_000,
    "cache-nexora-buildx-2027-01-": 1_000_000_000,
    "cache-nexora-apt-2027-01": 300_000_000,
    "cache-admin-python-2027-01": 200_000_000,
}
OPTIONAL_PRUNE_ORDER = (
    "cache-admin-python-2027-01",
    "cache-nexora-apt-2027-01",
    "cache-nexora-buildkit-2027-01",
    "cache-nexora-python-2027-01",
    "cache-nexora-buildx-2027-01-",
    "cache-ai-gemma-2027-01",
)
CLOUD_CACHE_BUDGET_BYTES = 1_500_000_000


def repository_name() -> str:
    value = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not value or value.count("/") != 1:
        raise RuntimeError("GITHUB_REPOSITORY must contain owner/repository.")
    return value


def token_value() -> str:
    token = (
        os.environ.get("GH_TOKEN")
        or os.environ.get("GITHUB_TOKEN")
        or os.environ.get("UMN_GITHUB_SOURCE_TOKEN")
        or ""
    ).strip()
    if not token:
        raise RuntimeError("A GitHub token is required for Actions cache inventory.")
    return token


def api_request(url: str, token: str, method: str = "GET") -> tuple[int, bytes]:
    request = urllib.request.Request(
        url,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": "Bearer " + token,
            "X-GitHub-Api-Version": API_VERSION,
            "User-Agent": "UMN-Actions-Cache-Budget/1.0",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as error:
        detail = error.read(2048).decode("utf-8", "replace")
        raise RuntimeError(
            f"GitHub Actions cache API returned HTTP {error.code}: {detail}"
        ) from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise RuntimeError(f"GitHub Actions cache API request failed: {error}") from error


def list_caches(repo: str, token: str) -> list[dict[str, Any]]:
    caches: list[dict[str, Any]] = []
    page = 1
    while True:
        query = urllib.parse.urlencode({"per_page": 100, "page": page})
        url = f"https://api.github.com/repos/{repo}/actions/caches?{query}"
        _, body = api_request(url, token)
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as error:
            raise RuntimeError("GitHub returned invalid JSON for the cache inventory.") from error
        batch = payload.get("actions_caches")
        if not isinstance(batch, list):
            raise RuntimeError("GitHub cache inventory omitted actions_caches.")
        caches.extend(item for item in batch if isinstance(item, dict))
        total = int(payload.get("total_count", len(caches)))
        if len(caches) >= total or not batch:
            return caches
        page += 1


def cache_size(item: dict[str, Any]) -> int:
    try:
        size = int(item.get("size_in_bytes", 0))
    except (TypeError, ValueError):
        raise RuntimeError("GitHub returned a cache entry with an invalid size.")
    if size < 0:
        raise RuntimeError("GitHub returned a cache entry with a negative size.")
    return size


def directory_size(paths: list[str]) -> int:
    total = 0
    for raw in paths:
        path = Path(raw)
        if not path.exists():
            continue
        if path.is_symlink():
            raise RuntimeError(f"Refusing to size a symlink cache path: {path}")
        if path.is_file():
            total += path.stat().st_size
            continue
        for root, dirs, files in os.walk(path, followlinks=False):
            root_path = Path(root)
            for name in list(dirs):
                candidate = root_path / name
                if candidate.is_symlink():
                    dirs.remove(name)
            for name in files:
                candidate = root_path / name
                if candidate.is_symlink():
                    continue
                total += candidate.stat().st_size
    return total


def disposable_cache(key: str, size_bytes: int = 0) -> bool:
    normalized = key.lower()
    cap = MAX_CACHE_ENTRY_BYTES.get(key)
    if cap is None:
        cap = next(
            (limit for prefix, limit in MAX_CACHE_ENTRY_BYTES.items() if prefix.endswith("-") and key.startswith(prefix)),
            None,
        )
    if cap is not None and size_bytes > cap:
        return True
    if key in KEEP_KEYS:
        return False
    if normalized.startswith(PERMANENT_MTX_PREFIX):
        return True
    return any(marker in normalized for marker in DISPOSABLE_BUILDKIT_MARKERS)


def cloud_cache_bytes(caches: list[dict[str, Any]], owner: str) -> int:
    prefixes = (f"cloud-{owner}-", "umn-cloud-file-", "umn-cloud-folder-")
    return sum(
        cache_size(item)
        for item in caches
        if str(item.get("key", "")).startswith(prefixes)
    )


def write_output(allowed: bool, reason: str, used: int, candidate: int, projected: int) -> None:
    output = os.environ.get("GITHUB_OUTPUT", "").strip()
    if output:
        with open(output, "a", encoding="utf-8") as stream:
            stream.write(f"allowed={'true' if allowed else 'false'}\n")
            stream.write(f"reason={reason.replace(chr(10), ' ')}\n")
            stream.write(f"used_bytes={used}\n")
            stream.write(f"candidate_bytes={candidate}\n")
            stream.write(f"projected_bytes={projected}\n")


def prune(repo: str, token: str) -> int:
    caches = list_caches(repo, token)
    targets = [item for item in caches if disposable_cache(str(item.get("key", "")), cache_size(item))]
    deleted = 0
    for item in targets:
        cache_id = item.get("id")
        if not isinstance(cache_id, int) or cache_id <= 0:
            raise RuntimeError("Refusing to delete a cache with an invalid numeric ID.")
        url = f"https://api.github.com/repos/{repo}/actions/caches/{cache_id}"
        try:
            status, _ = api_request(url, token, "DELETE")
        except RuntimeError as error:
            if "HTTP 404" in str(error):
                print(f"[UMN Cache Budget] Cache id={cache_id} was already evicted; continuing.")
                continue
            raise
        if status != 204:
            raise RuntimeError(f"GitHub did not confirm deletion of disposable cache {cache_id}.")
        deleted += 1
        print(
            f"[UMN Cache Budget] Deleted regenerable cache id={cache_id} "
            f"key={item.get('key', '')!r} size={cache_size(item)} bytes."
        )
    remaining = list_caches(repo, token)
    buildx_entries = [
        item for item in remaining
        if str(item.get("key", "")).startswith("cache-nexora-buildx-2027-01-")
    ]
    buildx_entries.sort(
        key=lambda item: str(item.get("created_at", "")),
        reverse=True,
    )
    for item in buildx_entries[2:]:
        cache_id = item.get("id")
        if not isinstance(cache_id, int) or cache_id <= 0:
            raise RuntimeError("Refusing to delete an old BuildKit cache with an invalid numeric ID.")
        try:
            status, _ = api_request(
                f"https://api.github.com/repos/{repo}/actions/caches/{cache_id}",
                token,
                "DELETE",
            )
        except RuntimeError as error:
            if "HTTP 404" in str(error):
                continue
            raise
        if status != 204:
            raise RuntimeError(f"GitHub did not confirm deletion of old BuildKit cache {cache_id}.")
        deleted += 1
        print(f"[UMN Cache Budget] Pruned superseded BuildKit generation key={item.get('key')!r}.")

    remaining = list_caches(repo, token)
    used = sum(cache_size(item) for item in remaining)
    cloud_used = cloud_cache_bytes(remaining, repo.split("/", 1)[0])
    if used > TOTAL_BUDGET_BYTES and cloud_used <= CLOUD_CACHE_BUDGET_BYTES:
        # Keep user data and the primary llama.cpp cache. If the repository is
        # still over budget, evict only known regenerable lower-priority caches.
        for optional_key in OPTIONAL_PRUNE_ORDER:
            matches = [
                entry for entry in remaining
                if str(entry.get("key", "")) == optional_key
                or (optional_key.endswith("-") and str(entry.get("key", "")).startswith(optional_key))
            ]
            for item in matches:
                cache_id = item.get("id")
                if not isinstance(cache_id, int) or cache_id <= 0:
                    raise RuntimeError("Refusing to delete an optional cache with an invalid numeric ID.")
                try:
                    status, _ = api_request(
                        f"https://api.github.com/repos/{repo}/actions/caches/{cache_id}",
                        token,
                        "DELETE",
                    )
                    if status != 204:
                        raise RuntimeError(f"GitHub did not confirm deletion of optional cache {cache_id}.")
                except RuntimeError as error:
                    if "HTTP 404" in str(error):
                        continue
                    raise
                deleted += 1
                used -= cache_size(item)
                print(
                    f"[UMN Cache Budget] Evicted lower-priority regenerable cache "
                    f"key={optional_key!r} size={cache_size(item)} bytes to stay below 9 GB."
                )
            if used <= TOTAL_BUDGET_BYTES:
                break
        remaining = list_caches(repo, token)
        used = sum(cache_size(item) for item in remaining)
    print(
        f"[UMN Cache Budget] Prune complete: deleted={deleted}, "
        f"remaining_entries={len(remaining)}, usage={used}/{TOTAL_BUDGET_BYTES} bytes "
        f"({used / 1_000_000_000:.3f} GB), Cloud snapshots={cloud_cache_bytes(remaining, repo.split('/', 1)[0])} bytes."
    )
    if used > TOTAL_BUDGET_BYTES:
        print(
            "::warning::Existing non-disposable cache entries already exceed the 9 GB "
            "policy. New cache writes will be refused until usage falls below budget."
        )
    return deleted


def check(
    repo: str,
    token: str,
    key: str,
    paths: list[str],
    max_entry_bytes: int,
    reserve_bytes: int,
) -> bool:
    if not key or any(character in key for character in "\r\n"):
        raise RuntimeError("A non-empty, single-line cache key is required.")
    caches = list_caches(repo, token)
    used = sum(cache_size(item) for item in caches)
    candidate = directory_size(paths)
    if candidate <= 0:
        reason = "candidate path is empty or missing"
        allowed = False
    elif candidate > max_entry_bytes:
        reason = f"candidate exceeds per-entry cap ({candidate}>{max_entry_bytes})"
        allowed = False
    elif any(str(item.get("key", "")) == key and str(item.get("ref", "")) == "refs/heads/main" for item in caches):
        reason = "cache key already exists; immutable cache will not be overwritten"
        allowed = False
    else:
        projected = used + candidate + reserve_bytes + SAFETY_RESERVE_BYTES
        allowed = projected <= TOTAL_BUDGET_BYTES
        reason = (
            "within 9 GB repository budget"
            if allowed
            else f"would exceed 9 GB budget after reserve ({projected}>{TOTAL_BUDGET_BYTES})"
        )
    projected = used + candidate + reserve_bytes + SAFETY_RESERVE_BYTES
    print(
        f"[UMN Cache Budget] key={key} used={used} candidate={candidate} "
        f"reserve={reserve_bytes} safety={SAFETY_RESERVE_BYTES} projected={projected} "
        f"budget={TOTAL_BUDGET_BYTES} allowed={str(allowed).lower()} reason={reason}"
    )
    write_output(allowed, reason, used, candidate, projected)
    return allowed


def report(repo: str, token: str) -> None:
    caches = list_caches(repo, token)
    used = sum(cache_size(item) for item in caches)
    print(
        f"[UMN Cache Budget] {len(caches)} entries; "
        f"{used}/{TOTAL_BUDGET_BYTES} bytes ({used / 1_000_000_000:.3f}/9.000 GB)."
    )
    for item in sorted(caches, key=cache_size, reverse=True):
        print(
            f"  {cache_size(item) / 1_000_000_000:8.3f} GB  "
            f"{item.get('key', '')}  ref={item.get('ref', '')} "
            f"last_accessed={item.get('last_accessed_at', '')}"
        )
    if used > TOTAL_BUDGET_BYTES:
        print("::warning::Repository cache usage is above the 9 GB operational budget.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("prune", help="Delete only oversized/regenerable legacy build caches.")
    report_parser = subparsers.add_parser("report", help="Report exact repository cache usage.")
    check_parser = subparsers.add_parser("check", help="Preflight one cache save against the 9 GB budget.")
    check_parser.add_argument("--key", required=True)
    check_parser.add_argument("--path", action="append", required=True)
    check_parser.add_argument("--max-entry-bytes", type=int, default=3_000_000_000)
    check_parser.add_argument("--reserve-bytes", type=int, default=0)
    args = parser.parse_args()
    try:
        repo, token = repository_name(), token_value()
        if args.command == "prune":
            prune(repo, token)
        elif args.command == "report":
            report(repo, token)
        else:
            allowed = check(
                repo, token, args.key, args.path,
                args.max_entry_bytes, args.reserve_bytes,
            )
            # A cache miss is not a service failure. The caller gates only the
            # optional cache/save step on this output.
            return 0
    except (RuntimeError, OSError, ValueError) as error:
        print(f"::error::[UMN Cache Budget] {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
