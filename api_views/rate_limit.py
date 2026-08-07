"""Dependency-free sliding-window rate limiting for the authentication routes.

Counters live in process memory, which is sufficient for VAmPI's single-process
entrypoint. A multi-process or multi-replica deployment would need a shared
store such as Redis, since each process would otherwise keep its own counters
and the effective limit would scale with the process count.
"""

import time
from collections import defaultdict, deque
from functools import wraps
from threading import Lock

from flask import Response, request

# Requests allowed per window, per client address, across the auth routes.
# Generous enough that ordinary use never trips it, far below what credential
# stuffing or enumeration needs.
IP_LIMIT = 60
IP_WINDOW_SECONDS = 60

# Failed logins allowed per window against a single account, regardless of the
# address they come from. This is the limit that actually blunts a brute-force
# attempt, and distributing the attack across addresses does not evade it.
ACCOUNT_LIMIT = 10
ACCOUNT_WINDOW_SECONDS = 60


class SlidingWindowCounter:
    """Tracks recent event timestamps per key and reports when a key is over budget."""

    def __init__(self):
        self._events = defaultdict(deque)
        self._lock = Lock()

    def _prune(self, key, cutoff):
        events = self._events[key]
        while events and events[0] <= cutoff:
            events.popleft()
        if not events:
            # Drop the empty deque so idle keys cannot accumulate indefinitely.
            del self._events[key]

    def hit(self, key, limit, window):
        """Record an event. Returns seconds to wait if over the limit, else None."""
        now = time.monotonic()
        with self._lock:
            self._prune(key, now - window)
            events = self._events[key]
            if len(events) >= limit:
                return max(1, int(window - (now - events[0])) + 1)
            events.append(now)
            return None

    def reset(self, key):
        """Forget a key's history, e.g. after a successful authentication."""
        with self._lock:
            self._events.pop(key, None)


_ip_counter = SlidingWindowCounter()
_account_counter = SlidingWindowCounter()


def _client_address():
    # remote_addr only. X-Forwarded-For is client-controlled unless a trusted
    # proxy is known to overwrite it, and honouring it here would let an
    # attacker sidestep the limit with a forged header.
    return request.remote_addr or "unknown"


def _too_many(retry_after):
    body = '{ "status": "fail", "message": "Too many requests. Please try again later."}'
    return Response(
        body,
        429,
        mimetype="application/json",
        headers={"Retry-After": str(retry_after)},
    )


def rate_limit_ip(view):
    """Cap how often a single client address may call this route."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        retry_after = _ip_counter.hit(
            (view.__name__, _client_address()), IP_LIMIT, IP_WINDOW_SECONDS
        )
        if retry_after is not None:
            return _too_many(retry_after)
        return view(*args, **kwargs)

    return wrapper


def account_attempt(username):
    """Record a failed login for an account. Returns seconds to wait, or None."""
    if not username:
        return None
    return _account_counter.hit(
        str(username).lower(), ACCOUNT_LIMIT, ACCOUNT_WINDOW_SECONDS
    )


def account_succeeded(username):
    """Clear an account's failure history after a successful login."""
    if username:
        _account_counter.reset(str(username).lower())


def account_rate_limited_response(retry_after):
    return _too_many(retry_after)
