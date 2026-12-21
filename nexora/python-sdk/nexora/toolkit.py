"""Expanded, workspace-confined utility surface for the UMN NEXORA SDK."""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import logging
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
import zlib
from collections import defaultdict
from contextlib import contextmanager
from functools import wraps
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping
from concurrent.futures import ThreadPoolExecutor


def _root() -> Path:
    root = Path(os.environ.get("NEXORA_WORKSPACE", "/workspace")).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def workspace_path(value: str | os.PathLike = ".") -> Path:
    """Resolve a workspace-relative path and reject traversal or symlink escapes."""
    path = Path(value)
    candidate = (path if path.is_absolute() else _root() / path).resolve()
    if not candidate.is_relative_to(_root()):
        raise ValueError("Path must stay inside the NEXORA workspace.")
    return candidate


def workspace_exists(path=".") -> bool:
    return workspace_path(path).exists()


def workspace_is_file(path=".") -> bool:
    return workspace_path(path).is_file()


def workspace_is_dir(path=".") -> bool:
    return workspace_path(path).is_dir()


def workspace_mkdir(path, parents=True, exist_ok=True) -> Path:
    target = workspace_path(path)
    target.mkdir(parents=parents, exist_ok=exist_ok)
    return target


def workspace_touch(path, parents=True) -> Path:
    target = workspace_path(path)
    if parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.touch(exist_ok=True)
    return target


def workspace_list(path=".", pattern="*", recursive=False) -> list[str]:
    root = workspace_path(path)
    if not root.is_dir():
        raise NotADirectoryError(str(root))
    iterator = root.rglob(pattern) if recursive else root.glob(pattern)
    return sorted(str(p.relative_to(_root())) for p in iterator)


def workspace_walk(path=".") -> Iterator[tuple[str, list[str], list[str]]]:
    root = workspace_path(path)
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [d for d in dirs if not (Path(current) / d).is_symlink()]
        yield str(Path(current).relative_to(_root())), sorted(dirs), sorted(files)


def workspace_read_text(path, encoding="utf-8") -> str:
    return workspace_path(path).read_text(encoding=encoding)


def workspace_write_text(path, value, encoding="utf-8", create_parents=True) -> Path:
    target = workspace_path(path)
    if create_parents:
        target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(str(value), encoding=encoding)
    return target


def workspace_append_text(path, value, encoding="utf-8") -> Path:
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding=encoding) as stream:
        stream.write(str(value))
    return target


def workspace_read_bytes(path) -> bytes:
    return workspace_path(path).read_bytes()


def workspace_write_bytes(path, value: bytes) -> Path:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError("value must be bytes-like")
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(bytes(value))
    return target


def workspace_copy(source, destination) -> Path:
    src, dst = workspace_path(source), workspace_path(destination)
    if src.is_dir():
        shutil.copytree(src, dst, dirs_exist_ok=True, symlinks=False)
    else:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst, follow_symlinks=True)
    return dst


def workspace_move(source, destination) -> Path:
    src, dst = workspace_path(source), workspace_path(destination)
    dst.parent.mkdir(parents=True, exist_ok=True)
    return Path(shutil.move(str(src), str(dst)))


def workspace_remove(path, recursive=False) -> bool:
    target = workspace_path(path)
    if target == _root():
        raise ValueError("The workspace root cannot be removed.")
    if target.is_dir():
        if not recursive:
            target.rmdir()
        else:
            shutil.rmtree(target)
    elif target.exists() or target.is_symlink():
        target.unlink()
    return True


def workspace_stat(path=".") -> dict:
    stat = workspace_path(path).stat()
    return {"size": stat.st_size, "mtime": stat.st_mtime, "is_file": workspace_path(path).is_file(),
            "is_dir": workspace_path(path).is_dir(), "mode": stat.st_mode}


def workspace_size(path=".") -> int:
    target = workspace_path(path)
    if target.is_file():
        return target.stat().st_size
    return sum(p.stat().st_size for p in target.rglob("*") if p.is_file() and not p.is_symlink())


def workspace_hash(path, algorithm="sha256", chunk_size=1024 * 1024) -> str:
    digest = hashlib.new(algorithm)
    with workspace_path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def workspace_tempfile(suffix="", prefix="nexora-", directory=".") -> Path:
    folder = workspace_path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(suffix=suffix, prefix=prefix, dir=folder)
    os.close(fd)
    return Path(name)


def workspace_tempdir(prefix="nexora-", directory=".") -> Path:
    folder = workspace_path(directory)
    folder.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=prefix, dir=folder))


def workspace_zip(source, destination) -> Path:
    src, dst = workspace_path(source), workspace_path(destination)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(dst, "w", zipfile.ZIP_DEFLATED) as archive:
        if src.is_file():
            archive.write(src, src.name)
        else:
            for item in src.rglob("*"):
                if item.is_file() and not item.is_symlink():
                    archive.write(item, item.relative_to(src.parent))
    return dst


def workspace_unzip(archive, destination=".") -> list[str]:
    src, dst = workspace_path(archive), workspace_path(destination)
    dst.mkdir(parents=True, exist_ok=True)
    extracted = []
    with zipfile.ZipFile(src) as zf:
        for info in zf.infolist():
            target = (dst / info.filename).resolve()
            if not target.is_relative_to(dst.resolve()):
                raise ValueError("Archive contains a path outside the destination.")
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                target.parent.mkdir(parents=True, exist_ok=True)
                with zf.open(info) as inp, target.open("wb") as out:
                    shutil.copyfileobj(inp, out)
            extracted.append(str(target.relative_to(_root())))
    return extracted


def workspace_tar(source, destination) -> Path:
    src, dst = workspace_path(source), workspace_path(destination)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dst, "w:gz") as archive:
        archive.add(src, arcname=src.name, recursive=True)
    return dst


def workspace_untar(archive, destination=".") -> list[str]:
    src, dst = workspace_path(archive), workspace_path(destination)
    dst.mkdir(parents=True, exist_ok=True)
    extracted = []
    with tarfile.open(src, "r:*") as tf:
        for member in tf.getmembers():
            target = (dst / member.name).resolve()
            if not target.is_relative_to(dst.resolve()) or member.issym() or member.islnk():
                raise ValueError("Archive contains an unsafe path or link.")
        tf.extractall(dst, filter="data")
        extracted = [str((dst / m.name).resolve().relative_to(_root())) for m in tf.getmembers()]
    return extracted


def data_read_json(path, encoding="utf-8"):
    return json.loads(workspace_read_text(path, encoding))


def data_write_json(path, value, indent=2, ensure_ascii=False) -> Path:
    return workspace_write_text(path, json.dumps(value, indent=indent, ensure_ascii=ensure_ascii) + "\n")


def data_read_jsonl(path, encoding="utf-8") -> list:
    return [json.loads(line) for line in workspace_read_text(path, encoding).splitlines() if line.strip()]


def data_write_jsonl(path, rows: Iterable[Mapping], encoding="utf-8") -> Path:
    text = "".join(json.dumps(row, ensure_ascii=False, separators=(",", ":")) + "\n" for row in rows)
    return workspace_write_text(path, text, encoding)


def data_read_csv(path, **kwargs):
    import pandas as pd
    return pd.read_csv(workspace_path(path), **kwargs)


def data_write_csv(path, frame, index=False, **kwargs) -> Path:
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    frame.to_csv(target, index=index, **kwargs)
    return target


def data_read_parquet(path, **kwargs):
    import pandas as pd
    return pd.read_parquet(workspace_path(path), **kwargs)


def data_write_parquet(path, frame, index=False, **kwargs) -> Path:
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    frame.to_parquet(target, index=index, **kwargs)
    return target


def data_read_yaml(path):
    import yaml
    return yaml.safe_load(workspace_read_text(path))


def data_write_yaml(path, value) -> Path:
    import yaml
    return workspace_write_text(path, yaml.safe_dump(value, allow_unicode=True, sort_keys=False))


def data_read_toml(path):
    import tomllib
    return tomllib.loads(workspace_read_text(path))


def data_read_excel(path, **kwargs):
    import pandas as pd
    return pd.read_excel(workspace_path(path), **kwargs)


def data_write_excel(path, frame, **kwargs) -> Path:
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    frame.to_excel(target, index=False, **kwargs)
    return target


def http_request(method, url, **kwargs):
    import requests
    kwargs.setdefault("timeout", 30)
    return requests.request(str(method).upper(), url, **kwargs)


def http_get(url, **kwargs):
    return http_request("GET", url, **kwargs)


def http_post(url, **kwargs):
    return http_request("POST", url, **kwargs)


def http_put(url, **kwargs):
    return http_request("PUT", url, **kwargs)


def http_delete(url, **kwargs):
    return http_request("DELETE", url, **kwargs)


def http_fetch_json(url, **kwargs):
    response = http_get(url, **kwargs)
    response.raise_for_status()
    return response.json()


def http_download(url, destination, chunk_size=1024 * 1024, **kwargs) -> Path:
    target = workspace_path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    response = http_get(url, stream=True, **kwargs)
    response.raise_for_status()
    with target.open("wb") as stream:
        for chunk in response.iter_content(chunk_size=chunk_size):
            if chunk:
                stream.write(chunk)
    return target


def http_upload(url, source, field="file", **kwargs):
    import requests
    path = workspace_path(source)
    with path.open("rb") as stream:
        files = {field: (path.name, stream)}
        kwargs.setdefault("timeout", 60)
        return requests.post(url, files=files, **kwargs)


def system_run(argv, cwd=".", timeout=60, check=True, env=None, text=True):
    if isinstance(argv, (str, bytes)):
        raise TypeError("Pass a list of command arguments; shell strings are not accepted.")
    result = subprocess.run(list(argv), cwd=workspace_path(cwd), timeout=timeout, check=False,
                            capture_output=True, text=text, env=env)
    if check and result.returncode:
        raise subprocess.CalledProcessError(result.returncode, argv, result.stdout, result.stderr)
    return result


def system_which(executable):
    return shutil.which(str(executable))


def system_environment(name=None):
    if name is not None:
        return os.environ.get(str(name))
    return dict(os.environ)


def system_require_env(name):
    value = os.environ.get(str(name))
    if not value:
        raise RuntimeError(f"Required environment variable {name!r} is not set.")
    return value


def system_info() -> dict:
    return {"system": platform.system(), "release": platform.release(), "machine": platform.machine(),
            "python": platform.python_version(), "cpu_count": os.cpu_count() or 1,
            "workspace": str(_root())}


def notebook_display(value):
    from IPython.display import display
    return display(value)


def notebook_markdown(value):
    from IPython.display import Markdown, display
    return display(Markdown(str(value)))


def notebook_html(value):
    from IPython.display import HTML, display
    return display(HTML(str(value)))


def notebook_image(path, width=None):
    from IPython.display import Image, display
    return display(Image(filename=str(workspace_path(path)), width=width))


def notebook_clear(wait=False):
    from IPython.display import clear_output
    return clear_output(wait=wait)


def notebook_progress(total=100, description="Progress"):
    from IPython.display import display
    import ipywidgets as widgets
    bar = widgets.IntProgress(value=0, min=0, max=int(total), description=str(description))
    display(bar)
    return bar


def notebook_table(rows, headers=None):
    from IPython.display import display
    import pandas as pd
    frame = pd.DataFrame(rows, columns=headers)
    display(frame)
    return frame


def notebook_save_figure(path, figure=None, dpi=150, **kwargs) -> Path:
    import matplotlib.pyplot as plt
    target = workspace_path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    (figure or plt.gcf()).savefig(target, dpi=dpi, bbox_inches="tight", **kwargs)
    return target


def util_slugify(value, max_length=80):
    text = re.sub(r"[^a-z0-9]+", "-", str(value).lower()).strip("-")
    return text[:max_length].strip("-")


def util_chunks(iterable, size):
    size = int(size)
    if size < 1:
        raise ValueError("size must be positive")
    chunk = []
    for item in iterable:
        chunk.append(item)
        if len(chunk) == size:
            yield chunk
            chunk = []
    if chunk:
        yield chunk


def util_flatten(iterable):
    for item in iterable:
        if isinstance(item, (list, tuple)):
            yield from util_flatten(item)
        else:
            yield item


def util_unique(iterable, key=None):
    seen, result = set(), []
    for item in iterable:
        marker = key(item) if key else item
        if marker not in seen:
            seen.add(marker)
            result.append(item)
    return result


def util_group_by(iterable, key):
    fn = key if callable(key) else lambda item: item[key]
    result = defaultdict(list)
    for item in iterable:
        result[fn(item)].append(item)
    return dict(result)


def util_base64_encode(value: bytes | str) -> str:
    raw = value.encode() if isinstance(value, str) else bytes(value)
    return base64.b64encode(raw).decode("ascii")


def util_base64_decode(value: str, as_text=False):
    raw = base64.b64decode(value, validate=True)
    return raw.decode("utf-8") if as_text else raw


def util_url_encode(value):
    return urllib.parse.quote(str(value), safe="")


def util_url_decode(value):
    return urllib.parse.unquote(str(value))


def util_compress(value: bytes | str, level=6) -> bytes:
    raw = value.encode() if isinstance(value, str) else bytes(value)
    return zlib.compress(raw, level)


def util_decompress(value: bytes, as_text=False):
    raw = zlib.decompress(value)
    return raw.decode("utf-8") if as_text else raw


def util_hash(value: bytes | str, algorithm="sha256") -> str:
    raw = value.encode() if isinstance(value, str) else bytes(value)
    return hashlib.new(algorithm, raw).hexdigest()


def util_retry(attempts=3, delay=0.5, backoff=2.0, exceptions=(Exception,)):
    def decorate(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            wait = float(delay)
            for attempt in range(int(attempts)):
                try:
                    return fn(*args, **kwargs)
                except exceptions:
                    if attempt + 1 >= int(attempts):
                        raise
                    time.sleep(wait)
                    wait *= float(backoff)
        return wrapped
    return decorate


@contextmanager
def util_timer(label="operation", logger=None):
    start = time.perf_counter()
    result = {"label": str(label)}
    try:
        yield result
    finally:
        result["seconds"] = time.perf_counter() - start
        (logger or logging.getLogger("nexora")).info("%s took %.3fs", label, result["seconds"])


def util_parallel_map(function, iterable, max_workers=4):
    with ThreadPoolExecutor(max_workers=max(1, int(max_workers))) as pool:
        return list(pool.map(function, iterable))


def util_retry_call(function, *args, attempts=3, delay=0.5, **kwargs):
    last = None
    for attempt in range(max(1, int(attempts))):
        try:
            return function(*args, **kwargs)
        except Exception as exc:
            last = exc
            if attempt + 1 < attempts:
                time.sleep(delay * (2 ** attempt))
    raise last


__all__ = [name for name in globals() if name.startswith((
    "workspace_", "data_", "http_", "system_", "notebook_", "util_"
))]
