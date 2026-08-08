import os
import secrets
import threading
import time
from collections import defaultdict, deque

import connexion
from flask import jsonify, request
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException

vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')

SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(vuln_app.app.root_path, 'database/database.db')
vuln_app.app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# HS256 signing key for the auth tokens minted in models/user_model.py.
# Read from the environment when supplied, otherwise a cryptographically strong
# value generated ONCE at import so every token stays verifiable for the whole
# life of the process. Never logged, printed or returned in a response.
vuln_app.app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_urlsafe(64)
# start the db
db = SQLAlchemy(vuln_app.app)

'''
 Rate limiting for the credential-accepting endpoints only.
 A per client IP sliding window keeps /users/v1/login and /users/v1/register
 from being brute forced. Every other route (/books/v1*, /users/v1, /me,
 /users/v1/_debug, /createdb, /) is deliberately left untouched.
'''
RATE_LIMIT_PATHS = frozenset({'/users/v1/login', '/users/v1/register'})
RATE_LIMIT_WINDOW = 30  # seconds
RATE_LIMIT_MAX_REQUESTS = 15  # per window, per client IP, per endpoint

_rate_limit_hits = defaultdict(deque)
_rate_limit_lock = threading.Lock()


def _rate_limit_key():
    # Only POSTs to the auth endpoints are throttled. remote_addr is used on
    # purpose: X-Forwarded-For is client controlled here and would hand every
    # attacker a free bypass.
    path = request.path.rstrip('/') or '/'
    if request.method != 'POST' or path not in RATE_LIMIT_PATHS:
        return None
    return request.remote_addr or 'unknown', path


def rate_limit_auth_endpoints():
    key = _rate_limit_key()
    if key is None:
        return None
    now = time.monotonic()
    with _rate_limit_lock:
        hits = _rate_limit_hits[key]
        while hits and now - hits[0] >= RATE_LIMIT_WINDOW:
            hits.popleft()
        if len(hits) >= RATE_LIMIT_MAX_REQUESTS:
            # Blocked requests are not recorded, so the window drains once the
            # burst stops instead of locking the client out indefinitely.
            retry_after = max(1, int(RATE_LIMIT_WINDOW - (now - hits[0])) + 1)
        else:
            hits.append(now)
            retry_after = None
        if len(_rate_limit_hits) > 1024:
            for stale in [k for k, v in _rate_limit_hits.items() if not v]:
                del _rate_limit_hits[stale]
    if retry_after is None:
        return None
    response = jsonify({
        "status": "fail",
        "message": "Too many requests. Please try again later.",
    })
    response.status_code = 429
    response.headers['Retry-After'] = str(retry_after)
    return response
vuln_app.app.before_request(rate_limit_auth_endpoints)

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
