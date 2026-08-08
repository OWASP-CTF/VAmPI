import hmac
import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User

# Email validation limits (RFC 5321). Inputs are length-capped *before* any regex
# runs so that no attacker controlled string can drive pathological matching.
EMAIL_MAX_LENGTH = 254
EMAIL_LOCAL_MAX_LENGTH = 64
DOMAIN_MAX_LENGTH = 253
DOMAIN_LABEL_MAX_LENGTH = 63

# Each pattern below is a single character class with one quantifier: no nested
# quantifiers, no alternation, therefore linear time and ReDoS-free (CWE-1333).
LOCAL_PART_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+$")
DOMAIN_LABEL_RE = re.compile(r"^[A-Za-z0-9-]+$")
TLD_RE = re.compile(r"^[A-Za-z]{2,63}$")

# Compared against when the supplied username does not exist so that the failed
# login path costs the same regardless of whether the account is real.
DUMMY_PASSWORD = "$vampi$no$such$user$"


def is_valid_email(address):
    """Linear-time email validator used by update_email.

    Deliberately avoids backtracking-prone constructs: the input is length
    capped, split on structural characters, and each piece is matched against a
    trivial anchored character class.
    """
    if not isinstance(address, str):
        return False
    if not address or len(address) > EMAIL_MAX_LENGTH:
        return False
    if address.count('@') != 1:
        return False
    local, _, domain = address.partition('@')
    if not local or len(local) > EMAIL_LOCAL_MAX_LENGTH:
        return False
    if local.startswith('.') or local.endswith('.') or '..' in local:
        return False
    if not LOCAL_PART_RE.match(local):
        return False
    if not domain or len(domain) > DOMAIN_MAX_LENGTH:
        return False
    labels = domain.split('.')
    if len(labels) < 2:
        return False
    for label in labels:
        if not label or len(label) > DOMAIN_LABEL_MAX_LENGTH:
            return False
        if label.startswith('-') or label.endswith('-'):
            return False
        if not DOMAIN_LABEL_RE.match(label):
            return False
    if not TLD_RE.match(labels[-1]):
        return False
    return True


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    # CWE-200 / OWASP API3 (excessive data exposure): this listing used to return
    # every user's plaintext password and admin flag. The projection is now the
    # same non-sensitive one served by the already-public GET /users/v1, so the
    # endpoint discloses nothing that was not public before. See json_debug().
    return Response(json.dumps({'users': User.get_all_users_debug()}), 200, mimetype="application/json")


def me():
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        user = User.query.filter_by(username=resp['sub']).first()
        responseObject = {
            'status': 'success',
            'data': {
                'username': user.username,
                'email': user.email,
                'admin': user.admin
            }
        }
        return Response(json.dumps(responseObject), 200, mimetype="application/json")
        

def get_by_username(username):
    if User.get_user(username):
        return Response(str(User.get_user(username)), 200, mimetype="application/json")
    else:
        return Response(error_message_helper("User not found"), 404, mimetype="application/json")


def register_user():
    request_data = request.get_json()
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # CWE-915 / OWASP API3 (mass assignment): only an explicit allowlist of
            # fields is bound. A client supplied "admin" is ignored, so the model
            # default (admin=False) always applies.
            user = User(username=request_data['username'], password=request_data['password'],
                        email=request_data['email'])
            db.session.add(user)
            db.session.commit()

            responseObject = {
                'status': 'success',
                'message': 'Successfully registered. Login to receive an auth token.'
            }

            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        except jsonschema.exceptions.ValidationError as exc:
            return Response(error_message_helper(exc.message), 400, mimetype="application/json")
    else:
        # CWE-204 / OWASP API2: do not confirm that the username is taken.
        return Response(error_message_helper("Unable to register with the provided details."), 200,
                        mimetype="application/json")


def login_user():
    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        # CWE-204 / OWASP API2 (user and password enumeration): the comparison is
        # performed in constant time and against a dummy value when the account
        # does not exist, so neither the message, the status code nor the response
        # time distinguishes "unknown user" from "wrong password".
        supplied = str(request_data.get('password')).encode('utf-8')
        stored = (user.password if user else DUMMY_PASSWORD).encode('utf-8')
        password_matches = hmac.compare_digest(supplied, stored)
        if user and password_matches:
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # Single generic failure for both branches.
        return Response(error_message_helper("Username or Password Incorrect!"), 200,
                        mimetype="application/json")
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(exc.message), 400, mimetype="application/json")
    except:
        return Response(error_message_helper("An error occurred!"), 200, mimetype="application/json")


def token_validator(auth_header):
    if auth_header:
        try:
            auth_token = auth_header.split(" ")[1]
        except:
            auth_token = ""
    else:
        auth_token = ""
    if auth_token:
        # if auth_token is valid we get back the username of the user
        return User.decode_auth_token(auth_token)
    else:
        return {'error': 'Invalid token. Please log in again.'}


def update_email(username):
    request_data = request.get_json()
    try:
        jsonschema.validate(request_data, update_email_schema)
    except:
        return Response(error_message_helper("Please provide a proper JSON body."), 400, mimetype="application/json")
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        user = User.query.filter_by(username=resp['sub']).first()
        # CWE-1333 / OWASP API4 (ReDoS): the catastrophically backtracking regex is
        # replaced by a length-capped, linear-time validator. Same 204/400 contract.
        if is_valid_email(request_data.get('email')):
            user.email = request_data.get('email')
            db.session.commit()
            responseObject = {
                'status': 'success',
                'data': {
                    'username': user.username,
                    'email': user.email
                }
            }
            return Response(json.dumps(responseObject), 204, mimetype="application/json")
        else:
            return Response(error_message_helper("Please Provide a valid email address."), 400,
                            mimetype="application/json")


def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        # CWE-639 / OWASP API1 (BOLA): the account to update is taken from the
        # authenticated subject, never from the attacker controlled URL path. A
        # mismatch is refused outright rather than silently redirected.
        if username != resp['sub']:
            return Response(error_message_helper("You may only change your own password!"), 401,
                            mimetype="application/json")
        if request_data and request_data.get('password'):
            user = User.query.filter_by(username=resp['sub']).first()
            if not user:
                return Response(error_message_helper("User Not Found"), 400, mimetype="application/json")
            user.password = request_data.get('password')
            db.session.commit()
            responseObject = {
                'status': 'success',
                'Password': 'Updated.'
            }
            return Response(json.dumps(responseObject), 204, mimetype="application/json")
        else:
            return Response(error_message_helper("Malformed Data"), 400, mimetype="application/json")


def delete_user(username):
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        user = User.query.filter_by(username=resp['sub']).first()
        if user.admin:
            if bool(User.delete_user(username)):
                responseObject = {
                    'status': 'success',
                    'message': 'User deleted.'
                }
                return Response(json.dumps(responseObject), 200, mimetype="application/json")
            else:
                return Response(error_message_helper("User not found!"), 404, mimetype="application/json")
        else:
            return Response(error_message_helper("Only Admins may delete users!"), 401, mimetype="application/json")
