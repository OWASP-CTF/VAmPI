import os
import secrets
import connexion
from flask import jsonify
from flask_sqlalchemy import SQLAlchemy
from connexion.exceptions import ProblemException
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

vuln_app = connexion.App(__name__, specification_dir='./openapi_specs')

SQLALCHEMY_DATABASE_URI = 'sqlite:///' + os.path.join(vuln_app.app.root_path, 'database/database.db')
vuln_app.app.config['SQLALCHEMY_DATABASE_URI'] = SQLALCHEMY_DATABASE_URI
vuln_app.app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Use a strong, unpredictable signing key. A hardcoded/weak SECRET_KEY lets an
# attacker forge valid JWTs offline. Allow overriding via env var for
# deployments that need stable keys across restarts, otherwise generate a
# cryptographically secure random key at boot.
vuln_app.app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
# start the db
db = SQLAlchemy(vuln_app.app)

# Basic resource & rate limiting to mitigate brute-force / DoS style abuse.
limiter = Limiter(
    key_func=get_remote_address,
    app=vuln_app.app,
    default_limits=["200 per minute"],
    storage_uri="memory://",
)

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
