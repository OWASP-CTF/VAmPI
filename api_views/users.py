import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User
from app import vuln


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    # Listing every account was reachable with no token at all, handing any
    # anonymous caller the full username/email roster (CWE-200).
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    # This endpoint dumps every account, so it is administrator-only. It used to
    # be reachable with no token at all, exposing the whole user table (CWE-200).
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    user = User.query.filter_by(username=resp['sub']).first()
    if not user:
        return Response(error_message_helper("Invalid token. Please log in again."), 401,
                        mimetype="application/json")
    if not user.admin:
        return Response(error_message_helper("Only Admins may access this resource!"), 403,
                        mimetype="application/json")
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
    # Same exposure as get_all_users: an unauthenticated caller could confirm
    # any username and read its email address one lookup at a time (CWE-200).
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    if User.get_user(username):
        return Response(str(User.get_user(username)), 200, mimetype="application/json")
    else:
        return Response(error_message_helper("User not found"), 404, mimetype="application/json")


def register_user():
    request_data = request.get_json()
    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, register_user_schema)
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(exc.message), 400, mimetype="application/json")

    responseObject = {
        'status': 'success',
        'message': 'Successfully registered. Login to receive an auth token.'
    }

    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        # Only ever bind the allowlisted fields. Honouring a client-supplied
        # `admin` key let anyone self-register as an administrator
        # (CWE-915). An `admin` key in the body is accepted but ignored.
        user = User(username=request_data['username'], password=request_data['password'],
                    email=request_data['email'])
        db.session.add(user)
        db.session.commit()
    # A taken username gets the exact same success-shaped response as a fresh
    # one, and the stored account is left completely untouched. The old
    # "User already exists. Please Log in." reply was an account-existence
    # oracle that let anyone enumerate valid usernames (CWE-204).
    return Response(json.dumps(responseObject), 200, mimetype="application/json")


def login_user():
    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        # Compare against the stored salted hash. The old `==` check against a
        # cleartext column both required storing the credential and compared it
        # non-constant-time (CWE-256/CWE-916).
        if user and user.check_password(request_data.get('password')):
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # One generic failure message for both a wrong password and an unknown
        # username. Distinct messages let an attacker enumerate valid accounts
        # (CWE-204).
        if (user and not user.check_password(request_data.get('password'))) or (not user):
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
        # Always validate with the bounded pattern. The original alternative
        # used nested quantifiers ("([-.\w]*[0-9a-zA-Z])*") whose backtracking
        # is exponential in the input length, so a single crafted address hung
        # the worker (CWE-1333). This pattern has no ambiguous nesting.
        #
        # It is still not linear: "[a-z0-9]+[\._]?[a-z0-9]+" has two adjacent
        # unbounded quantifiers over overlapping classes, so a non-matching run
        # of "a" costs O(n^2) to reject. That is harmless only because
        # update_email_schema now caps the address at 254 characters before
        # this line is reached. Do not remove that cap.
        regex = r'^[a-z0-9]+[\._]?[a-z0-9]+[@]\w+[.]\w{2,3}$'
        if (re.search(regex, str(request_data.get('email')))):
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
            # The target account is always the authenticated principal from the
            # token. Trusting the `username` path parameter let any logged-in
            # user reset anyone else's password (CWE-639).
            user = User.query.filter_by(username=resp['sub']).first()
            if not user:
                return Response(error_message_helper("User Not Found"), 400, mimetype="application/json")
            # Hash on every write path, otherwise a password reset would put a
            # cleartext credential back into the table (CWE-256).
            user.set_password(request_data.get('password'))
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
        if not user:
            return Response(error_message_helper("Invalid token. Please log in again."), 401,
                            mimetype="application/json")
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
