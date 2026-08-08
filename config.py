import os
import secrets
import connexion
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException

vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')

SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(vuln_app.app.root_path, 'database/database.db')
vuln_app.app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# The token signing key must be unguessable. A short dictionary word lets anyone recover
# it offline from a single token and then forge a token for any user, including admins.
# An operator supplied key is honoured only when it is long enough to be a real key,
# otherwise a strong one is minted for the lifetime of the process.
_configured_secret = os.environ.get('SECRET_KEY', '')
vuln_app.app.config['SECRET_KEY'] = (
    _configured_secret if len(_configured_secret) >= 32 else secrets.token_urlsafe(64)
)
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
