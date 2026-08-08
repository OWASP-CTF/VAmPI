import hmac
import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views.json_schemas import *
from api_views.rate_limit import (
    client_key,
    failed_login_limiter,
    login_limiter,
    register_limiter,
    too_many_requests,
)
from flask import jsonify, Response, request, json
from models.user_model import User

# RFC 5321 caps an address at 254 characters. Rejecting anything longer bounds the work the
# validator can be asked to do before the pattern is ever applied.
EMAIL_MAX_LENGTH = 254
# No nested quantifiers, so this pattern cannot be driven into catastrophic backtracking.
EMAIL_REGEX = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9._-]+\.[A-Za-z]{2,}")

# Fields a client is allowed to supply when registering. Anything else in the body, in
# particular "admin", is dropped instead of being assigned onto the new user.
REGISTRATION_FIELDS = ('username', 'password', 'email')


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    return_value = jsonify({'users': User.get_all_users_debug()})
    return return_value

def me():
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        user = User.query.filter_by(username=resp['sub']).first()
        if not user:
            return Response(error_message_helper("Invalid token. Please log in again."), 401,
                            mimetype="application/json")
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
    user = User.get_user(username)
    if user:
        return Response(str(user), 200, mimetype="application/json")
    else:
        return Response(error_message_helper("User not found"), 404, mimetype="application/json")


def register_user():
    key = client_key()
    retry_after = register_limiter.check(key)
    if retry_after:
        return too_many_requests(retry_after)
    register_limiter.hit(key)

    request_data = request.get_json()
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # Only the allowlisted fields are read off the request. Honouring a client
            # supplied "admin" here let anyone register themselves as an administrator.
            attributes = {field: request_data[field] for field in REGISTRATION_FIELDS}
            user = User(**attributes)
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


def login_user():
    key = client_key()
    # Every attempt is bounded, and failed attempts far more tightly, so the endpoint
    # cannot be driven as an unlimited credential guessing oracle.
    retry_after = login_limiter.check(key) or failed_login_limiter.check(key)
    if retry_after:
        return too_many_requests(retry_after)
    login_limiter.hit(key)

    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        # The comparison always runs, in constant time, against a placeholder when the
        # username is unknown, so neither timing nor control flow distinguishes the cases.
        stored_password = user.password if user else ''
        password_matches = hmac.compare_digest(
            str(request_data.get('password')).encode('utf-8'),
            str(stored_password).encode('utf-8'),
        )
        if user and password_matches:
            failed_login_limiter.reset(key)
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # One message for both an unknown username and a wrong password, so the response
        # cannot be used to enumerate which usernames exist.
        failed_login_limiter.hit(key)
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
        if not user:
            return Response(error_message_helper("Invalid token. Please log in again."), 401,
                            mimetype="application/json")
        email = str(request_data.get('email'))
        # The previous pattern nested quantifiers, so a long unmatchable address made the
        # engine backtrack exponentially and hung the worker. The length is capped first and
        # the pattern below matches in linear time on any input.
        if len(email) > EMAIL_MAX_LENGTH or not EMAIL_REGEX.fullmatch(email):
            return Response(error_message_helper("Please Provide a valid email address."), 400,
                            mimetype="application/json")
        user.email = email
        db.session.commit()
        responseObject = {
            'status': 'success',
            'data': {
                'username': user.username,
                'email': user.email
            }
        }
        return Response(json.dumps(responseObject), 204, mimetype="application/json")


def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        # A password may only be changed by its owner. The account named in the path is
        # tied to the authenticated principal instead of being trusted, which is what let
        # any logged in user overwrite anyone else's password and take over the account.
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
        if user and user.admin:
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
