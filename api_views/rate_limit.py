'''
 Process-local request throttling (A06).

 VAmPI runs as a single process with no shared cache, so a per-process fixed
 window is enough to stop credential brute force and the enumeration probes it
 enables. It is deliberately dependency-free - adding a limiter package would
 widen the supply chain (A03) for a few dozen lines of logic.

 Two properties this deliberately has:

 * Callers ask `is_exhausted()` *before* doing the expensive work, so an
   over-budget request is refused without a password hash ever being computed.
   Consulting the budget afterwards would shed no CPU and stop no brute force.
 * Budgets are keyed by `(action, client address, subject)`. Giving the subject
   its own bucket means guessing at `admin` cannot lock `name1` out, and one
   noisy client behind a shared address cannot deny the whole endpoint to
   everyone else on that address.
'''
import threading
import time
from collections import OrderedDict

from flask import Response, json, request

from config import security_log

# action -> (max events, window seconds) per (client address, subject)
LIMITS = {
    # Failed logins only; successful ones are never charged. Refusing further
    # attempts necessarily also refuses the account's real owner while the
    # window is open - that is what makes it a real block rather than
    # decoration, and the (client, username) key keeps the blast radius to one
    # account from one address. The window is deliberately short so a locked
    # account recovers in half a minute.
    'login': (15, 30),
    # Second bucket for the same endpoint, keyed on the address alone. Without
    # it, rotating the username field gives every request a fresh bucket, so
    # the per-username limit above never fires - and since a failed login now
    # computes a pbkdf2 hash even for unknown accounts (the timing equalizer),
    # that spray is also a cheap way to saturate a single-process server. It
    # additionally stops an attacker flushing their own exhausted per-username
    # entry out of the LRU by spraying throwaway names.
    'login_client': (50, 60),
    # Charged after validation, and high enough that a functional test run
    # creating accounts in bulk is unaffected.
    'register': (60, 60),
    'update_password': (20, 60),
}

# Hard cap on tracked keys. Eviction is least-recently-touched first, which is
# O(1); the previous implementation only dropped already-expired windows, so a
# spray of live keys freed nothing and rescanned the whole dict every call.
MAX_TRACKED = 10000

_lock = threading.Lock()
_events = OrderedDict()


def client_id():
    # Deliberately not X-Forwarded-For: that header is attacker-controlled here
    # (no trusted proxy sits in front of this app), so honouring it would let a
    # brute forcer reset its own budget on every request.
    return request.remote_addr or 'unknown'


def _key(action, subject):
    return (action, client_id(), subject or '')


def _current(key, action, now):
    # Caller holds _lock. Returns the live counter, or a fresh one if the
    # previous window has elapsed.
    window = LIMITS[action][1]
    count, start = _events.get(key, (0, now))
    if now - start >= window:
        return 0, now
    return count, start


def is_exhausted(action, subject=None):
    '''True when `subject` has already spent its budget for `action`.'''
    if action not in LIMITS:
        return False
    now = time.monotonic()
    key = _key(action, subject)
    with _lock:
        count, _ = _current(key, action, now)
    return count >= LIMITS[action][0]


def record_event(action, subject=None):
    '''Charge one event against the caller's budget for `action`.'''
    if action not in LIMITS:
        return
    now = time.monotonic()
    key = _key(action, subject)
    with _lock:
        count, start = _current(key, action, now)
        _events[key] = (count + 1, start)
        _events.move_to_end(key)
        while len(_events) > MAX_TRACKED:
            _events.popitem(last=False)


def too_many_requests(action):
    '''The 429 to return once `is_exhausted` says the budget is spent.'''
    security_log.warning('rate_limited action=%s client=%s', action, client_id())
    body = json.dumps({"status": "fail", "message": "Too many requests. Please try again later."})
    return Response(body, 429, mimetype="application/json")
