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
