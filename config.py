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

# Account and book creation were unbounded, so a single client could allocate
# rows without limit (CWE-770). The hook below budgets ONLY those two POST
# routes; every other method+path, login included, returns from it untouched.
# Wrapped because import-time code in this module must never raise: it is the
# container entrypoint's first import.
try:
    from api_views.rate_limit import install as _install_rate_limit

    _install_rate_limit(vuln_app.app)
except Exception:
    pass
