"""Fenced, two-phase delivery to an operator-selected loopback target."""

import http.client
import time
import urllib.error
import urllib.request

from . import store
from .policy import MAX_INT, canonical, integer, token
from .poll import _DeadlineHandler, _NoRedirectHandler, read_bounded_response, validate_endpoint


def _post(target, claim, timeout_ms):
    envelope = claim.envelope
    key = f"{envelope['bridge_id']}:{claim.event_seq}:{envelope['payload_sha256']}"
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "Idempotency-Key": key,
        "X-Bridge-Attempt": str(claim.attempt_number),
        "X-Bridge-Lease-Token": claim.lease_token,
    }
    request = urllib.request.Request(target, data=canonical(envelope).encode("ascii"),
                                     headers=headers, method="POST")
    deadline = time.monotonic() + timeout_ms / 1000
    handler = _DeadlineHandler(deadline)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler, handler)
    try:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        try:
            response = opener.open(request, timeout=remaining)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            read_bounded_response(response, 65_536, deadline)
            status = response.status
        outcome, code = store.target_result(status)
        return outcome, code, 0 if code == "TARGET_TRANSPORT_ERROR" else status
    except (OSError, http.client.HTTPException) as exc:
        cause = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        if isinstance(cause, TimeoutError) or time.monotonic() >= deadline:
            return "retryable", "TARGET_TIMEOUT", 0
        return "retryable", "TARGET_TRANSPORT_ERROR", 0
    finally:
        handler.close()


def deliver_batch(db, policy, target_url, worker_id, now_unix, max_events=None):
    origin, path = validate_endpoint(target_url)
    if not token(worker_id) or not integer(now_unix, 0, MAX_INT):
        raise ValueError("invalid delivery worker or timestamp")
    limit = policy.delivery.batch_limit if max_events is None else max_events
    if not integer(limit, 1, policy.delivery.batch_limit):
        raise ValueError("invalid delivery batch limit")

    receipt = {"attempted": 0, "dead_lettered": 0, "delivered": 0, "retry_scheduled": 0,
               "stale_leases_lost": 0, "worker_id": worker_id}
    seen = set()
    for _ in range(limit):
        claim = store.claim_next_delivery(db, policy, worker_id, now_unix, seen)
        if claim is None:
            break
        seen.add(claim.event_seq)
        receipt["attempted"] += 1
        outcome, code, status = _post(origin + path, claim, policy.delivery.target_timeout_ms)
        try:
            settled = store.settle_delivery(db, policy, claim.event_seq, worker_id, claim.lease_token,
                                            claim.attempt_number, now_unix, outcome, status, code)
        except store.StaleLeaseError:
            receipt["stale_leases_lost"] += 1
            break
        receipt[settled["state_after"]] += 1
    receipt["delivery_head_chain_sha256"] = store.delivery_head(db, policy)
    return receipt
