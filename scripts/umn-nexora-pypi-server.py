#!/usr/bin/env python3
"""Read-only private PEP 503 file server for NEXORA packages over Tailscale."""
from __future__ import annotations

import argparse
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Handler(SimpleHTTPRequestHandler):
    server_version = "UMN-NEXORA-PyPI/1.0"

    def __init__(self, *args, directory: str, **kwargs):
        super().__init__(*args, directory=directory, **kwargs)

    def list_directory(self, path):
        self.send_error(404, "Index page not found")
        return None

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/health":
            body = b"ok\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def do_HEAD(self):
        if self.path.split("?", 1)[0] == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", "3")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return
        super().do_HEAD()

    def end_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def log_message(self, fmt, *args):
        # Do not log query strings, which may contain package fragment hashes.
        path = self.path.split("?", 1)[0]
        print("%s - %s" % (self.address_string(), fmt % (path, *args[1:])), flush=True)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--bind", required=True)
    parser.add_argument("--port", type=int, default=8083)
    parser.add_argument("--directory", type=Path, default=Path("/var/lib/umn-pypi"))
    args = parser.parse_args()
    root = args.directory.resolve(strict=True)
    if not root.is_dir():
        raise SystemExit("PyPI document root is not a directory")
    server = ThreadingHTTPServer((args.bind, args.port), lambda *a, **kw: Handler(*a, directory=str(root), **kw))
    server.daemon_threads = True
    print(f"[UMN PyPI] Serving read-only PEP 503 files on {args.bind}:{args.port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
