#!/usr/bin/env python3
"""Stage verified UMN Cloud objects outside the live namespace for on-demand restore."""
import json
import os
import re
import shutil
import subprocess
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
DATA = Path(os.environ.get("UMN_CLOUD_DATA_DIR", ROOT / "runtime" / "umn-cloud-data"))
INDEX = Path(os.environ.get("UMN_CLOUD_CACHE_INDEX_PATH", ROOT / "runtime" / "umn-cloud-cache-index.json"))


def main():
    if not INDEX.is_file():
        raise SystemExit("UMN Cloud cache metadata index is missing; refusing to stage files.")
    payload = json.loads(INDEX.read_text(encoding="utf-8"))
    entries = payload.get("entries")
    if not isinstance(entries, list):
        raise SystemExit("UMN Cloud cache metadata index is invalid.")
    # Recover a directory swap interrupted by a runner shutdown.
    users_root = DATA / "users"
    if users_root.exists():
        for candidate in sorted(users_root.rglob("*"), key=lambda p: len(p.parts), reverse=True):
            if re.fullmatch(r".+\.restore-old-[0-9a-f]{16}", candidate.name):
                original = candidate.with_name(candidate.name.split(".restore-old-", 1)[0])
                if not original.exists():
                    candidate.rename(original)
                elif candidate.is_dir():
                    shutil.rmtree(candidate, ignore_errors=True)
                else:
                    candidate.unlink(missing_ok=True)
            elif re.fullmatch(r".+\.restore-tree-[0-9a-f]{16}", candidate.name):
                if candidate.is_dir():
                    shutil.rmtree(candidate, ignore_errors=True)
                else:
                    candidate.unlink(missing_ok=True)
            elif re.fullmatch(r".+\.restore-[0-9a-f]{16}", candidate.name) and candidate.is_file():
                candidate.unlink(missing_ok=True)
    staged = 0
    for entry in entries:
        if entry.get("kind") != "file":
            continue
        rel = PurePosixPath(str(entry.get("path", "")))
        user_id = str(entry.get("user_id", ""))
        if rel.parts and rel.parts[0] == ".trash":
            entry["loaded"] = True
            continue
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", user_id) or rel.is_absolute() or any(p in {"", ".", ".."} for p in rel.parts):
            raise SystemExit("Unsafe path in UMN Cloud cache index.")
        target = DATA / "users" / user_id / Path(*rel.parts)
        if target.is_symlink():
            raise SystemExit("Symbolic link found while staging UMN Cloud file.")
        if target.exists():
            if not target.is_file():
                raise SystemExit("UMN Cloud cache index file path is not a regular file.")
            target.unlink()
            staged += 1
        entry["loaded"] = False
        # The local Vault worktree must retain its tracked blob without treating
        # this intentional lazy staging as a deletion to be synchronized.
        rel_git = Path("users") / user_id / Path(*rel.parts)
        subprocess.run(["git", "-C", str(DATA), "update-index", "--skip-worktree", "--", rel_git.as_posix()],
                       check=False, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for entry in entries:
        if entry.get("kind") == "folder":
            entry["loaded"] = False
    temp = INDEX.with_suffix(INDEX.suffix + ".tmp")
    temp.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(temp, 0o600)
    temp.replace(INDEX)
    print(f"[UMN Cloud Cache] Staged {staged} file payloads; names and types remain indexed.")
if __name__ == "__main__":
    main()
