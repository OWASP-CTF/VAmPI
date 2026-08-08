import logging
import os
import secrets
import sys

import connexion
from connexion.exceptions import ProblemException
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy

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


vuln_app.add_error_handler(ProblemException, custom_problem_handler)

vuln_app.add_api('openapi3.yml')
