#!/usr/bin/env python3
"""UMN Minecraft Java TCP gateway and browser explainer for V-2.0."""
import json
import select
import socket
import socketserver
import struct
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


def _read_varint(sock, first=None):
    value = 0
    count = 0
    while True:
        if first is not None:
            byte, first = first, None
        else:
            raw = sock.recv(1)
            if not raw:
                raise ConnectionError("client disconnected")
            byte = raw[0]
        value |= (byte & 0x7f) << (7 * count)
        count += 1
        if count > 5:
            raise ValueError("invalid VarInt")
        if not byte & 0x80:
            return value


def _recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining:
        part = sock.recv(remaining)
        if not part:
            raise ConnectionError("client disconnected")
        chunks.append(part)
        remaining -= len(part)
    return b"".join(chunks)


def _varint(value):
    out = bytearray()
    while True:
        byte = value & 0x7f
        value >>= 7
        if value:
            byte |= 0x80
        out.append(byte)
        if not value:
            return bytes(out)


def _packet(payload):
    return _varint(len(payload)) + payload


def _read_packet(sock):
    length = _read_varint(sock)
    if length < 1 or length > 65536:
        raise ValueError("invalid packet length")
    return _recv_exact(sock, length)


def _login_disconnect(sock, message):
    body = json.dumps({"text": message}, ensure_ascii=False, separators=(",", ":")).encode()
    sock.sendall(_packet(b"\x00" + _varint(len(body)) + body))


def _relay(left, right):
    sockets = [left, right]
    while True:
        readable, _, exceptional = select.select(sockets, [], sockets, 300)
        if exceptional or not readable:
            return
        for source in readable:
            data = source.recv(65536)
            if not data:
                return
            target = right if source is left else left
            target.sendall(data)


def start_gateway(bind_host, resolve_domain, is_online, dispatch_start, status_provider):
    class MinecraftHandler(socketserver.BaseRequestHandler):
        def handle(self):
            client = self.request
            client.settimeout(8)
            upstream = None
            try:
                packet = _read_packet(client)
                offset = 0
                packet_id = _read_varint_from_bytes(packet, offset)
                offset += _varint_size(packet_id)
                if packet_id != 0:
                    return
                protocol = _read_varint_from_bytes(packet, offset)
                offset += _varint_size(protocol)
                host_len = _read_varint_from_bytes(packet, offset)
                offset += _varint_size(host_len)
                if host_len < 1 or host_len > 255 or offset + host_len + 3 > len(packet):
                    return
                hostname = packet[offset:offset + host_len].decode("utf-8", "replace").split("\x00", 1)[0].strip().lower().rstrip(".")
                offset += host_len + 2
                intent = _read_varint_from_bytes(packet, offset)
                target = resolve_domain(hostname)
                if not target:
                    if intent == 1:
                        _send_status(client, status_provider(None, "Server does not exist"))
                        _await_ping(client)
                    elif intent in (2, 3):
                        _login_disconnect(client, "This Minecraft server does not exist.")
                    return
                instance = target.get("instance") or {}
                online = bool(is_online(instance))
                if intent == 1:
                    if online:
                        upstream = socket.create_connection((instance["tailscale_ip"], 25565), timeout=5)
                        upstream.settimeout(None)
                        client.settimeout(None)
                        upstream.sendall(_packet(packet))
                        _relay(client, upstream)
                    else:
                        _send_status(client, status_provider(instance, "Server is offline"))
                        _await_ping(client)
                    return
                if intent in (2, 3):
                    if not online:
                        try:
                            dispatch_start(instance)
                        except Exception:
                            pass
                        _login_disconnect(client, "This Minecraft server is starting. Please try again in a moment.")
                        return
                    upstream = socket.create_connection((instance["tailscale_ip"], 25565), timeout=8)
                    upstream.settimeout(None)
                    client.settimeout(None)
                    upstream.sendall(_packet(packet))
                    _relay(client, upstream)
            except (OSError, ValueError, UnicodeError, ConnectionError):
                return
            finally:
                if upstream:
                    try:
                        upstream.close()
                    except OSError:
                        pass

    class TCPServer(socketserver.ThreadingTCPServer):
        allow_reuse_address = True
        daemon_threads = True

    class BrowserHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = ("<!doctype html><meta charset=utf-8><title>UMN Minecraft domain</title>"
                    "<style>body{font:16px system-ui;background:#0b1020;color:#e8eefc;display:grid;"
                    "place-items:center;min-height:90vh}main{max-width:680px;padding:36px;border:1px solid #33415f;"
                    "border-radius:20px;background:#121b30}h1{color:#8ab4ff}</style><main><h1>🎮 Minecraft server address</h1>"
                    "<p>This address is for Minecraft Java Edition, not a website.</p>"
                    "<p>Open Minecraft → Multiplayer → Add Server, then enter this address.</p>"
                    "<p>If the server is offline, connect once to request it to start.</p></main>").encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_):
            return

    def serve():
        tcp = TCPServer((bind_host, 25565), MinecraftHandler)
        http = ThreadingHTTPServer((bind_host, 80), BrowserHandler)
        threading.Thread(target=http.serve_forever, daemon=True, name="umn-mc-browser").start()
        tcp.serve_forever(poll_interval=0.5)

    threading.Thread(target=serve, daemon=True, name="umn-mc-java-gateway").start()


def _read_varint_from_bytes(data, offset):
    value = 0
    count = 0
    while True:
        if offset >= len(data) or count > 5:
            raise ValueError("invalid VarInt")
        byte = data[offset]
        offset += 1
        value |= (byte & 0x7f) << (7 * count)
        count += 1
        if not byte & 0x80:
            return value


def _varint_size(value):
    return len(_varint(value))


def _send_status(sock, status):
    body = json.dumps(status, ensure_ascii=False, separators=(",", ":")).encode()
    sock.sendall(_packet(b"\x00" + _varint(len(body)) + body))


def _await_ping(sock):
    try:
        sock.settimeout(3)
        packet = _read_packet(sock)
        if packet and packet[0] == 1 and len(packet) >= 9:
            sock.sendall(_packet(b"\x01" + packet[1:9]))
    except (OSError, ValueError, ConnectionError):
        pass
