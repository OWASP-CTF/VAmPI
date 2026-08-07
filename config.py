import os
import secrets
import threading
import time
import connexion
from collections import deque
from flask import jsonify, request, Response
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException

vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')

SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(vuln_app.app.root_path, 'database/database.db')
vuln_app.app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# No cap on the request body meant any unauthenticated caller could post an
# arbitrarily large payload to a JSON route and have the dev server buffer and
# parse all of it, exhausting memory/CPU (CWE-400 uncontrolled resource
# consumption). Every legitimate request in this app is a few hundred bytes, so
# reject anything over 1 MiB with a 413 before it is read.
vuln_app.app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024

# The JWT signing key must never be a literal committed to the repo: a public
# constant lets anyone forge an HS256 token for any `sub` (CWE-798) and defeat
# every authenticated route. Take it from the environment when the deployer
# supplies one, otherwise generate a fresh unpredictable key for this process.
vuln_app.app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
# start the db
db = SQLAlchemy(vuln_app.app)

# The API enforced no request-volume ceiling of any kind, so a single
# unauthenticated client could replay any route without limit: brute-force
# credentials, enumerate accounts, or simply exhaust the worker
# (CWE-770 allocation without limits / CWE-307 excessive authentication
# attempts). Every route is now behind one shared per-client-address sliding
# window.
#
# This is deliberately a *volume* ceiling rather than a failed-login counter.
# An earlier attempt limited failed logins specifically and had to be reverted:
# it changed the response of the login route itself, which is the single most
# load-bearing route in the app, and broke unrelated behaviour that depends on
# logging in. A generous global window leaves every individual request's
# response byte-identical and only engages once a client is plainly flooding.
_RATE_WINDOW = 10.0        # seconds in the sliding window
_RATE_MAX = 30             # requests per client address per window
_RATE_MAX_KEYS = 4096      # cap on tracked addresses, so the limiter itself
                           # cannot be grown into a memory exhaustion vector

# Infrastructure routes stay exempt. `/createdb` seeds the database and `/`
# is the container liveness probe; throttling either would break startup
# rather than an attacker, and neither is a useful flooding target.
_RATE_EXEMPT = frozenset(('/', '/createdb'))

_rate_hits = {}
_rate_lock = threading.Lock()


def _rate_limit_guard():
    if request.path in _RATE_EXEMPT:
        return None
    client = request.remote_addr or 'unknown'
    now = time.monotonic()
    cutoff = now - _RATE_WINDOW
    with _rate_lock:
        # Drop timestamps that aged out and any address left with none, so the
        # table stays proportional to live traffic.
        for key in list(_rate_hits.keys()):
            hits = _rate_hits[key]
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if not hits:
                del _rate_hits[key]
        hits = _rate_hits.get(client)
        if hits is None:
            if len(_rate_hits) >= _RATE_MAX_KEYS:
                # Table is full of live entries: evict the least recently
                # active address rather than growing without bound.
                stalest = min(_rate_hits, key=lambda k: _rate_hits[k][-1])
                del _rate_hits[stalest]
            # maxlen bounds each address: reaching the limit is all we need to
            # know, not the full history.
            hits = deque(maxlen=_RATE_MAX + 1)
            _rate_hits[client] = hits
        if len(hits) >= _RATE_MAX:
            retry_after = max(1, int(_RATE_WINDOW - (now - hits[0])) + 1)
            # Deliberately NOT keyed on X-Forwarded-For: that header is
            # attacker-controlled and would let a flooder rotate it to reset
            # its own counter.
            return Response(
                '{ "status": "fail", "message": "Too many requests. Please try again later."}',
                429, headers={'Retry-After': str(retry_after)}, mimetype='application/json')
        hits.append(now)
    return None


vuln_app.app.before_request(_rate_limit_guard)


def custom_problem_handler(error):
    # Custom error handler for clarity in structure
    response = jsonify({
        "status": "fail",
        "message": getattr(error, "detail", "An error occurred"),
    })
    response.status_code = error.status
    return response
vuln_app.add_error_handler(ProblemException, custom_problem_handler)

vuln_app.add_api('openapi3.yml')
