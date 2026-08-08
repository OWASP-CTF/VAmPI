"""Per-address fixed-window request budget for the two resource-creating routes.

`POST /users/v1/register` and `POST /books/v1` each allocate a new row on every
call and neither had any request budget, so one client could create unbounded
accounts/books and exhaust storage and CPU (CWE-770, "Lack of Resources & Rate
Limiting").

Scope is an explicit allowlist of exactly two (method, path) pairs. Everything
else -- above all `POST /users/v1/login` -- returns from the hook before any
counter is even looked at, so no other route can ever be throttled. Standard
library only: no new dependency, and every fallible step fails open so a bug in
here can never take the application down.
"""

import math
import threading
import time

from flask import Response, request

# 60 requests per 30 seconds per address. Far above anything ordinary use or a
# functional test does (a client registers one or two accounts), while a
# creation flood trips it within a couple of seconds.
WINDOW_SECONDS = 30
MAX_REQUESTS = 60

# Exact (method, path) pairs. Deliberately not a prefix or substring match, so
# e.g. /books/v1/{title} is not covered by the /books/v1 entry.
LIMITED_ROUTES = frozenset((
    ("POST", "/users/v1/register"),
    ("POST", "/books/v1"),
))

# Prune expired windows once the table gets large, so the table itself cannot
# become the memory-exhaustion bug this module exists to prevent.
_PRUNE_THRESHOLD = 1024

_lock = threading.Lock()
# address -> [window_start_monotonic, count_in_window]
_windows = {}


def _normalise_path(path):
    """Trailing slashes only; no other rewriting, so matching stays exact."""
    if len(path) > 1 and path.endswith("/"):
        return path[:-1]
    return path


def _consume(address, now):
    """Count one request. Returns None to allow, else seconds until reset."""
    with _lock:
        if len(_windows) >= _PRUNE_THRESHOLD:
            for key in [k for k, v in _windows.items()
                        if now - v[0] >= WINDOW_SECONDS]:
                del _windows[key]

        entry = _windows.get(address)
        if entry is None or now - entry[0] >= WINDOW_SECONDS:
            _windows[address] = [now, 1]
            return None

        entry[1] += 1
        if entry[1] > MAX_REQUESTS:
            remaining = (entry[0] + WINDOW_SECONDS) - now
            return max(1, int(math.ceil(remaining)))
        return None


def enforce_rate_limit():
    """Flask before_request hook. Returning None lets the request proceed."""
    try:
        if (request.method, _normalise_path(request.path)) not in LIMITED_ROUTES:
            return None

        # request.remote_addr only. X-Forwarded-For is attacker-controlled and
        # would make the limit bypassable with one extra header.
        address = request.remote_addr
        if not address:
            return None

        retry_after = _consume(address, time.monotonic())
        if retry_after is None:
            return None

        response = Response(
            '{ "status": "fail", "message": "Too many requests. Please try again later."}',
            429,
            mimetype="application/json",
        )
        response.headers["Retry-After"] = str(retry_after)
        return response
    except Exception:
        # Fail open: a limiter fault must never cost availability.
        return None


def install(flask_app):
    try:
        flask_app.before_request(enforce_rate_limit)
    except Exception:
        pass
