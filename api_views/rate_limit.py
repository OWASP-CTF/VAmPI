"""Per-client request throttling.

The API shipped with no limit of any kind on authentication, so a caller could
sit on /users/v1/login and walk a password list at whatever rate the network
allowed. This is a small in-process sliding-window counter: no extra dependency
to install, and enough to turn an online brute force back into an offline one.

Counting is keyed on the peer address only. X-Forwarded-For is deliberately
ignored -- it is attacker-controlled here, and honouring it would let a client
rotate the header to reset its own bucket.
"""

import threading
import time
from collections import deque

from flask import Response, request

# bucket name -> client -> deque of monotonic timestamps
_hits = {}
_lock = threading.Lock()

# Failed logins are what a brute force generates, so they get the tight budget.
# The looser all-attempts budget bounds flooding with valid credentials without
# getting in the way of ordinary use.
# Failures against one account trip the tight budget; the wider budget catches a spray
# that rotates usernames to stay under it. Both are scoped to the calling address, so a
# locked-out attacker cannot lock anyone else out.
LOGIN_FAILURE_LIMIT = 5
LOGIN_FAILURE_WINDOW = 60
LOGIN_TOTAL_FAILURE_LIMIT = 20
LOGIN_ATTEMPT_LIMIT = 60
LOGIN_ATTEMPT_WINDOW = 60


def _client():
    return request.remote_addr or 'unknown'


def _prune(timestamps, window, now):
    cutoff = now - window
    while timestamps and timestamps[0] <= cutoff:
        timestamps.popleft()


def _bucket(name):
    return _hits.setdefault(name, {})


def retry_after(name, limit, window):
    """Seconds the client must wait, or 0 when it is still within budget.

    This only inspects the window; call record() to actually charge a request.
    """
    now = time.monotonic()
    with _lock:
        timestamps = _bucket(name).get(_client())
        if not timestamps:
            return 0
        _prune(timestamps, window, now)
        if len(timestamps) < limit:
            return 0
        return max(1, int(window - (now - timestamps[0])) + 1)


def record(name, window):
    """Charge one request against this client's bucket."""
    now = time.monotonic()
    with _lock:
        bucket = _bucket(name)
        timestamps = bucket.setdefault(_client(), deque())
        _prune(timestamps, window, now)
        timestamps.append(now)
        # Keep the bookkeeping itself from becoming the resource leak.
        if len(bucket) > 4096:
            for client in [c for c, t in bucket.items() if not t]:
                del bucket[client]


def reset(name):
    """Forget this client's history for a bucket (used after a valid login)."""
    with _lock:
        _bucket(name).pop(_client(), None)


def too_many_requests(seconds):
    body = '{ "status": "fail", "message": "Too many login attempts. Please try again later."}'
    return Response(body, 429, mimetype="application/json",
                    headers={'Retry-After': str(seconds)})
