"""In-process request throttling for the sensitive flows of the API.

VAmPI ships no rate limiting at all, which leaves login and registration open to
unbounded automated abuse (credential brute forcing, account flooding). This module
implements a small sliding window counter in memory so no extra dependency is needed.
It is per-process, which is what a single Flask worker needs.
"""
import threading
import time

from flask import Response, request


class SlidingWindowLimiter:
    """Allows at most `limit` recorded events per `window` seconds for a given key."""

    def __init__(self, limit, window):
        self.limit = limit
        self.window = window
        self._events = {}
        self._lock = threading.Lock()

    def _recent(self, key, now):
        cutoff = now - self.window
        events = [stamp for stamp in self._events.get(key, []) if stamp > cutoff]
        if events:
            self._events[key] = events
        else:
            self._events.pop(key, None)
        return events

    def check(self, key):
        """Return the seconds the key should back off for, or 0 when it is within budget."""
        now = time.monotonic()
        with self._lock:
            events = self._recent(key, now)
            if len(events) < self.limit:
                return 0
            return max(1, int(self.window - (now - events[0])) + 1)

    def hit(self, key):
        """Record one event against the key."""
        now = time.monotonic()
        with self._lock:
            events = self._recent(key, now)
            events.append(now)
            self._events[key] = events

    def reset(self, key):
        """Forget the key's history, e.g. once it proves it is a legitimate client."""
        with self._lock:
            self._events.pop(key, None)


def client_key():
    """Identify the caller by peer address.

    Forwarded-for headers are deliberately ignored: they are attacker controlled and
    would let a client mint a fresh budget for every request.
    """
    return request.remote_addr or 'unknown'


def too_many_requests(retry_after):
    return Response(
        '{ "status": "fail", "message": "Too many requests. Please try again later."}',
        429,
        mimetype="application/json",
        headers={'Retry-After': str(retry_after)},
    )


# Every login attempt counts against a generous ceiling, so a flood is bounded even when
# the credentials are valid. The window is short so honest clients recover quickly.
login_limiter = SlidingWindowLimiter(limit=50, window=10)
# Failed attempts are what credential stuffing looks like, so they get a tight ceiling.
# A successful login clears the counter, keeping legitimate users unaffected.
failed_login_limiter = SlidingWindowLimiter(limit=10, window=20)
# Account creation is a sensitive business flow; cap how fast it can be driven.
register_limiter = SlidingWindowLimiter(limit=25, window=10)
