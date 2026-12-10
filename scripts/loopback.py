"""Loopback HTTP peers used by the release fixtures. They never bind a public interface."""

import hashlib
import hmac
import json
import os
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from urllib.parse import quote

from webhook_bridge import auth
from webhook_bridge.policy import canonical


@contextmanager
def serve(get=None, post=None):
    """Serve (path, headers, bytes) callbacks returning (status, headers, bytes)."""
    errors = []

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def dispatch(self, callback):
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if self.request_version != "HTTP/1.1" or not 0 <= size <= 1_048_576:
                    raise ValueError("invalid fixture request")
                body = self.rfile.read(size)
                if callback is None:
                    status, headers, content = 405, {}, b""
                else:
                    status, headers, content = callback(self.path, self.headers, body)
            except Exception as exc:
                errors.append(exc)
                status, headers, content = 500, {}, b""
            self.send_response(status)
            self.send_header("Content-Length", str(len(content)))
            self.send_header("Connection", "close")
            for name, value in headers.items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(content)
            self.close_connection = True

        def do_GET(self):
            self.dispatch(get)

        def do_POST(self):
            self.dispatch(post)

        def log_message(self, *args):
            pass

    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.005})
        thread.start()
        try:
            yield f"http://127.0.0.1:{server.server_port}"
        finally:
            server.shutdown()
            thread.join()
        if errors:
            raise RuntimeError("loopback fixture request failed") from errors[0]


def private_ring(work, sources):
    """Provision unique OS-random material and exercise the private ring reader."""
    directory = work / "private"
    directory.mkdir(mode=0o700)
    entries = {}
    for source in sources:
        entries[source] = [dict(key_id=kid, status=status, secret_hex=os.urandom(32).hex())
                           for kid, status in (("current", "active"), ("previous", "retiring"))]
    path = directory / "secrets.json"
    fd = os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        json.dump({"format_version": 1, "sources": entries}, stream)
    return auth.load_secrets(path)


def signed_pages(pages, ring, source, now):
    """Verify the exact GET target and sign each response against the request cursor."""
    routes = {}
    for cursor, page in pages.items():
        path = "/feed" if cursor is None else "/feed?cursor=" + quote(cursor, safe="")
        routes[path] = cursor, canonical(page).encode("ascii")
    secret = ring[source]["current"].secret_bytes

    def respond(path, headers, body):
        fields = (b"webhook-bridge:v1:poll-req", source.encode(), b"current", str(now).encode(), path.encode())
        message = b"".join(len(field).to_bytes(4, "big") + field for field in fields)
        expected = f"t={now},kid=current,v1=" + hmac.new(secret, message, hashlib.sha256).hexdigest()
        if body or not hmac.compare_digest(expected, headers.get("X-Bridge-Signature", "")):
            raise ValueError("poll request authentication failed")
        cursor, raw = routes[path]
        signature = auth.sign_poll_response(ring, source, "current", now, cursor, raw)
        return 200, {"X-Source-Signature": signature}, raw

    return respond
