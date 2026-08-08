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

# --- Challenge-7-Weak-JWT ---------------------------------------------------
# The JWT signing key used to be the literal 'random', which is trivially
# guessable and let anyone forge tokens for any user (including admins).
# Take an operator supplied key when it is strong enough, otherwise mint a
# cryptographically secure random key at start up.
_secret_key = os.getenv('SECRET_KEY') or os.getenv('JWT_SECRET_KEY')
if not _secret_key or len(_secret_key) < 32:
    _secret_key = secrets.token_urlsafe(64)
vuln_app.app.config['SECRET_KEY'] = _secret_key

# start the db
db = SQLAlchemy(vuln_app.app)

# --- Challenge-9-No-Rate-Limit ----------------------------------------------
# No endpoint enforced any request budget, so credential brute force and
# general resource exhaustion were unrestricted.  Sliding window limiter keyed
# on client address + path, with a tighter budget for authentication and
# account mutation endpoints.
RATE_LIMIT_WINDOW = float(os.getenv('RATE_LIMIT_WINDOW', '10'))
RATE_LIMIT_DEFAULT = int(os.getenv('RATE_LIMIT_DEFAULT', '100'))
RATE_LIMIT_SENSITIVE = int(os.getenv('RATE_LIMIT_SENSITIVE', '15'))

_SENSITIVE_PREFIXES = ('/users/v1/login', '/users/v1/register')

_rate_lock = threading.Lock()
_rate_buckets = defaultdict(deque)


def _rate_limit_client():
    forwarded = request.headers.get('X-Forwarded-For', '')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def _rate_limit_for(path):
    if path.startswith(_SENSITIVE_PREFIXES) or path.endswith('/password') or path.endswith('/email'):
        return RATE_LIMIT_SENSITIVE
    return RATE_LIMIT_DEFAULT


@vuln_app.app.before_request
def _enforce_rate_limit():
    path = request.path or '/'
    limit = _rate_limit_for(path)
    key = (_rate_limit_client(), path)
    now = time.monotonic()
    with _rate_lock:
        bucket = _rate_buckets[key]
        while bucket and (now - bucket[0]) > RATE_LIMIT_WINDOW:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(RATE_LIMIT_WINDOW - (now - bucket[0])) + 1)
            response = jsonify({
                "status": "fail",
                "message": "Too many requests. Rate limit exceeded, please try again later."
            })
            response.status_code = 429
            response.headers['Retry-After'] = str(retry_after)
            return response
        bucket.append(now)
    return None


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
