import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User
from api_views.rate_limit import (account_attempt, account_rate_limited_response,
                                  account_succeeded, rate_limit_ip)


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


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


@rate_limit_ip
def register_user():
    request_data = request.get_json()
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # Only the username, password and email are taken from the request
            # body. Any other attribute a client supplies -- notably "admin" --
            # is ignored, so privilege cannot be self-assigned at registration.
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
        return Response(error_message_helper("User already exists. Please Log in."), 200, mimetype="application/json")


@rate_limit_ip
def login_user():
    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        if user and request_data.get('password') == user.password:
            # A valid login clears the account's failure history, so a user who
            # mistypes their password a few times is not locked out afterwards.
            account_succeeded(request_data.get('username'))
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # Past this point the attempt has failed. Count it against the targeted
        # account so guessing is throttled even when spread across addresses.
        retry_after = account_attempt(request_data.get('username'))
        if retry_after is not None:
            return account_rate_limited_response(retry_after)
        # A wrong username and a wrong password are reported identically, so the
        # response cannot be used to tell whether an account exists.
        if (user and request_data.get('password') != user.password) or (not user):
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


# Longest address RFC 5321 permits; bounds the work before any scanning.
MAX_EMAIL_LENGTH = 254

# Each pattern is anchored and free of nested quantifiers, so every one of them
# runs in time linear in the length of the segment it is applied to.
_EMAIL_LOCAL_RE = re.compile(r"^[0-9a-zA-Z]([-.\w]*[0-9a-zA-Z])?$")
# Two characters minimum, mirroring the original pattern's "(label\.)+" group.
_EMAIL_LABEL_RE = re.compile(r"^[0-9a-zA-Z][-\w]*[0-9a-zA-Z]$")
_EMAIL_TLD_RE = re.compile(r"^[a-zA-Z]{2,9}$")


def is_valid_email(email):
    """Validate an address without catastrophic backtracking.

    Splitting on the structural separators first means each sub-pattern sees a
    short, well-delimited segment and no pattern ever has to explore
    alternative ways of dividing the input.
    """
    if not email or len(email) > MAX_EMAIL_LENGTH:
        return False
    parts = email.split('@')
    if len(parts) != 2:
        return False
    local, domain = parts
    if not _EMAIL_LOCAL_RE.match(local):
        return False
    labels = domain.split('.')
    # At least one label plus a TLD, matching the original pattern's "(label\.)+tld".
    if len(labels) < 2:
        return False
    if not _EMAIL_TLD_RE.match(labels[-1]):
        return False
    return all(_EMAIL_LABEL_RE.match(label) for label in labels[:-1])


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
        if is_valid_email(str(request_data.get('email'))):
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
        if request_data.get('password'):
            # The target account is taken from the authenticated token subject,
            # never from the caller-controlled path segment, so a caller can
            # only ever change their own password.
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
