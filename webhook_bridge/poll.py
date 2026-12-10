"""Authenticated loopback HTTP polling with a durable checkpoint for each page."""

import http.client
import re
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from . import auth, payload, store
from .policy import MAX_INT, closed, integer, token

CURSOR_TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,255}")


class PollTransportError(ValueError):
    """The local upstream could not provide a complete bounded HTTP response."""


def validate_endpoint(url):
    # urlsplit strips certain leading and embedded controls. Check the original
    # input before allowing the parser to normalize anything.
    if type(url) is not str or not url.isascii() or not url.isprintable() or " " in url:
        raise PollTransportError("invalid poll endpoint characters")
    try:
        parts = urllib.parse.urlsplit(url)
        port = parts.port
    except ValueError:
        raise PollTransportError("invalid poll authority") from None
    if (parts.scheme != "http" or parts.hostname != "127.0.0.1" or port is None
            or not 1 <= port <= 65535 or parts.netloc != f"{parts.hostname}:{port}"):
        raise PollTransportError("poll endpoint requires an explicit IPv4 loopback port")
    path = urllib.parse.unquote(parts.path)
    if (not path.startswith("/") or "//" in path or "\\" in path
            or any(segment in {".", ".."} for segment in path.split("/"))
            or any(c.isspace() or not c.isprintable() for c in path)
            or "?" in url or "#" in url):
        raise PollTransportError("invalid poll endpoint path")
    return f"http://{parts.netloc}", parts.path


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def http_error_302(self, req, fp, code, msg, headers):
        # Pass the original response to the caller without interpreting Location.
        raise urllib.error.HTTPError(req.full_url, code, "redirect forbidden", headers, fp)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


class _DeadlineHandler(urllib.request.HTTPHandler):
    """Interrupt both header and body reads even if the peer keeps sending bytes."""

    def __init__(self, deadline):
        super().__init__()
        self.deadline = deadline
        self.timer = None

    def http_open(self, req):
        handler = self

        class Connection(http.client.HTTPConnection):
            def connect(self):
                super().connect()
                handler.arm(self.sock)

        return self.do_open(Connection, req)

    def arm(self, sock):
        def interrupt():
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass  # The response may already have closed the socket.

        self.timer = threading.Timer(max(0.0, self.deadline - time.monotonic()), interrupt)
        self.timer.start()

    def close(self):
        if self.timer is not None:
            self.timer.cancel()
            self.timer.join()


def read_bounded_response(response, limit, deadline):
    body = bytearray()
    while len(body) <= limit:
        chunk = response.read1(min(65_536, limit + 1 - len(body)))
        if time.monotonic() >= deadline:
            raise TimeoutError("response deadline exceeded")
        if not chunk:
            break
        body.extend(chunk)
    if len(body) > limit:
        raise OSError("response exceeds byte limit")
    if response.length not in (None, 0):
        raise OSError("incomplete response")
    return bytes(body)


def fetch_page(origin, path_and_query, signature, spec):
    request = urllib.request.Request(origin + path_and_query, headers={"X-Bridge-Signature": signature})
    deadline = time.monotonic() + spec.timeout_ms / 1000
    handler = _DeadlineHandler(deadline)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler, handler)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise PollTransportError("poll deadline exceeded")
        with opener.open(request, timeout=remaining) as response:
            if response.status != 200:
                raise PollTransportError("poll requires HTTP 200")
            body = read_bounded_response(response, spec.max_page_bytes, deadline)
            signatures = response.headers.get_all("X-Source-Signature", [])
            return body, signatures[0] if len(signatures) == 1 else ""
    except urllib.error.HTTPError as exc:
        exc.close()
        raise PollTransportError("upstream returned an HTTP error") from None
    except (OSError, http.client.HTTPException):
        raise PollTransportError("poll transport failed") from None
    finally:
        handler.close()


def parse_page(raw_page, source_spec, current_cursor, seen_cursors):
    page = payload.decode_body(raw_page)
    if not closed(page, "events", "has_more", "next_cursor"):
        raise payload.PayloadError("INVALID_POLL_PAGE")
    events, more, cursor = page["events"], page["has_more"], page["next_cursor"]
    if (type(events) is not list or len(events) > source_spec.poll.max_events_per_page
            or type(more) is not bool or (cursor is not None and not token(cursor, CURSOR_TOKEN))):
        raise payload.PayloadError("INVALID_POLL_PAGE")
    if not events:
        if more or cursor != current_cursor:
            raise payload.PayloadError("INVALID_POLL_PAGE")
        return [], False, cursor
    if cursor is None or cursor == current_cursor or cursor in seen_cursors:
        raise payload.PayloadError("INVALID_POLL_PAGE")
    envelopes = [payload.validate_envelope_obj(item, source_spec) for item in events]
    if len({event.idempotency_key for event in envelopes}) != len(envelopes):
        raise payload.PayloadError("DUPLICATE_PAGE_EVENT_KEY")
    return envelopes, more, cursor


def poll_sync(db, policy, ring, source_id, endpoint_url, now_unix):
    spec = policy.sources.get(source_id)
    if spec is None or spec.poll is None:
        raise ValueError("source requires a poll policy")
    if not integer(now_unix, 0, MAX_INT):
        raise ValueError("invalid poll timestamp")
    auth.require_coverage(policy, ring)
    origin, path = validate_endpoint(endpoint_url)
    cursor, generation, head = store.poll_position(db, policy, source_id)
    seen = {cursor} if cursor is not None else set()
    receipt = {
        "admitted_pending": 0, "admitted_superseded": 0, "cursor_before": cursor,
        "cursor_after": cursor, "duplicates_ignored": 0, "pages_committed": 0,
        "head_chain_sha256": head, "reason_code": "OK", "source_id": source_id,
        "status": "ok", "truncated_by_page_limit": False,
    }
    for _ in range(spec.poll.max_pages_per_run):
        path_and_query = path if cursor is None else path + "?cursor=" + urllib.parse.quote(cursor, safe="")
        _, signature = auth.sign_poll_request(ring, source_id, now_unix, path_and_query)
        raw_page, header = fetch_page(origin, path_and_query, signature, spec.poll)
        result = store.apply_poll_page(
            db, policy, ring, source_id, cursor, seen, raw_page, header, now_unix,
            expected_pages=generation + receipt["pages_committed"],
        )
        for field in ("admitted_pending", "admitted_superseded", "duplicates_ignored", "pages_committed"):
            receipt[field] += result[field]
        for field in ("head_chain_sha256", "status", "reason_code", "cursor_after"):
            receipt[field] = result[field]
        if result["status"] == "denied" or not result["has_more"]:
            break
        cursor = result["cursor_after"]
        seen.add(cursor)
    else:
        receipt["truncated_by_page_limit"] = True
    return receipt
