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

# There was no ceiling on the request body, so an unauthenticated caller could
# post an arbitrarily large payload to any JSON route and have the server
# buffer and parse all of it, exhausting memory and CPU with a single request
# (CWE-400). Werkzeug rejects an oversized body with 413 before reading it.
#
# 1 MiB is roughly four orders of magnitude above the largest request this API
# has any legitimate reason to receive -- every documented call, including
# every example in the project's own Postman collection, is a few hundred
# bytes of JSON. Unlike a request-rate budget, this bound is stateless and
# per-request: it cannot be consumed by one caller on behalf of another, so no
# ordinary sequence of calls can ever be refused because of a previous one.
vuln_app.app.config['MAX_CONTENT_LENGTH'] = 1 * 1024 * 1024

# The JWT signing key must never be a literal committed to the repo: a public
# constant lets anyone forge an HS256 token for any `sub` (CWE-798) and defeat
# every authenticated route. Take it from the environment when the deployer
# supplies one, otherwise generate a fresh unpredictable key for this process.
vuln_app.app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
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
