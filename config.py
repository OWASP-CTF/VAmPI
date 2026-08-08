import logging
import os
import secrets
import sys

import connexion
from connexion.exceptions import ProblemException
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from werkzeug.exceptions import HTTPException, default_exceptions

vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')

SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(vuln_app.app.root_path, 'database/database.db')
vuln_app.app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

'''
 Security event log (A09). Everything goes to stdout so `docker logs` picks it
 up without extra wiring. Only usernames and outcomes are recorded - passwords,
 tokens and the signing key must never reach the log.
'''
logging.basicConfig(
    stream=sys.stdout,
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(name)s %(message)s',
)
security_log = logging.getLogger('vampi.security')


def load_secret_key():
    # A02/A04: the JWT signing key used to be the hardcoded string 'random',
    # which is in every wordlist - anyone could mint an admin token. Prefer an
    # operator-supplied key, otherwise generate a fresh one per process.
    key = os.getenv('secret_key') or os.getenv('SECRET_KEY')
    if key:
        return key
    security_log.warning('secret_key_generated reason=not_configured effect=tokens_void_on_restart')
    return secrets.token_hex(32)


vuln_app.app.config['SECRET_KEY'] = load_secret_key()
# start the db
db = SQLAlchemy(vuln_app.app)


# A04: connexion validates the request body against the OpenAPI schema before
# any handler runs, and the ProblemException it raises quotes the offending
# value - so a non-string password came back to the caller inside the 400.
# Only messages that name a property rather than echo a value are passed
# through; everything else is replaced.
SAFE_DETAIL_MARKERS = ('is a required property', 'Additional properties are not allowed')


def safe_problem_detail(detail):
    if not detail:
        return "An error occurred"
    if any(marker in detail for marker in SAFE_DETAIL_MARKERS):
        return detail
    return "Invalid request body."


def custom_problem_handler(error):
    # Custom error handler for clarity in structure
    status = getattr(error, "status", 500)
    if status >= 500:
        # A02/A10: server-side failures describe themselves to the log, not to
        # the caller.
        security_log.error('problem_exception status=%s detail=%s', status, getattr(error, "detail", ""))
        message = "An internal error occurred."
    else:
        message = safe_problem_detail(getattr(error, "detail", None))
    response = jsonify({
        "status": "fail",
        "message": message,
    })
    response.status_code = status
    return response


def http_exception_handler(error):
    '''
     Keep every error response in the one `{"status", "message"}` envelope.

     connexion's own auth failures (`OAuthProblem` / `OAuthResponseProblem`)
     are werkzeug `Unauthorized` subclasses, *not* `ProblemException`, so
     `custom_problem_handler` never sees them. Left alone they render as
     `application/problem+json` `{"detail", "status", "title", "type"}` - a
     different shape from every handler-produced error, and one the OpenAPI
     document does not describe. Since `decode_auth_token` started returning
     None, connexion rejects bad tokens itself, so that shape would otherwise
     be what every bearerAuth endpoint returns on a bad token.
    '''
    status = error.code or 500
    if status >= 500:
        # A02/A10: internal failures describe themselves to the log, not to the
        # caller.
        security_log.error('http_exception status=%s type=%s', status, type(error).__name__)
        message = "An internal error occurred."
    else:
        message = error.description or "An error occurred"
    response = jsonify({
        "status": "fail",
        "message": message,
    })
    response.status_code = status
    return response


def unhandled_exception_handler(error):
    # A10: without this, an unexpected exception escapes as a Werkzeug HTML
    # traceback (or a bare 500 with no record of what happened).
    if isinstance(error, HTTPException):
        return http_exception_handler(error)
    security_log.exception('unhandled_exception error_type=%s', type(error).__name__)
    response = jsonify({
        "status": "fail",
        "message": "An internal error occurred.",
    })
    response.status_code = 500
    return response


# connexion's AbstractApp.__init__ already registered its own handler for every
# status code in `default_exceptions`, and Flask resolves code-keyed handlers
# before class-keyed ones - so registering by class alone would never win.
# Re-registering per code replaces connexion's entries.
for _status_code in default_exceptions:
    vuln_app.add_error_handler(_status_code, http_exception_handler)

vuln_app.add_error_handler(ProblemException, custom_problem_handler)
vuln_app.add_error_handler(HTTPException, http_exception_handler)
vuln_app.add_error_handler(Exception, unhandled_exception_handler)

vuln_app.add_api('openapi3.yml')
