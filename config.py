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

# The signing key was the literal string 'random'. It signs and verifies every JWT the
# application issues, so a single captured token yields the key offline in seconds and
# anyone can then mint {"sub": "admin"}. Take an operator-supplied key when one is given,
# otherwise a strong per-process random one.
vuln_app.app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_urlsafe(64)

# Bound the request body so a single caller cannot exhaust memory with an oversized
# payload. Werkzeug rejects anything larger with a 413 before the handler is reached.
vuln_app.app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024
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
