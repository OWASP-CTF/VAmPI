import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views import rate_limit
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User


# Linear-time address check. The pattern it replaces nested a quantified group whose
# inner class overlapped its own tail, so a short crafted local part pinned a CPU core
# for minutes. Here no repetition can match the same character two ways, and the length
# is bounded before the engine ever runs.
EMAIL_RE = re.compile(r"^[0-9a-zA-Z][-.0-9a-zA-Z_]*@([0-9a-zA-Z][-0-9a-zA-Z_]*[.])+[a-zA-Z]{2,9}$")
MAX_EMAIL_LENGTH = 254


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    # This handed every anonymous visitor the whole user table: cleartext passwords and
    # the admin flag for every account, which is a ready-made target list plus the
    # credentials to use it. The endpoint now returns the same public projection as
    # /users/v1 -- the credential column is not exposed to anyone.
    return jsonify({'users': User.get_all_users()})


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
            # Privilege is server-controlled and is never read from the request body: the
            # `admin` key used to be honoured, so a client could register itself an
            # administrator and reach the admin-gated user deletion. An unexpected key is
            # ignored rather than rejected, so well-behaved clients still get their 200.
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


def login_user():
    # Nothing bounded how fast credentials could be tried here, so an attacker could sit
    # on this endpoint and walk a password list at network speed. Failed attempts carry
    # the tight budget because that is what a guessing run produces; the all-attempts
    # budget bounds flooding with valid credentials without disturbing ordinary use.
    request_data = request.get_json(silent=True) or {}
    account_bucket = 'login-fail:' + str(request_data.get('username'))

    wait = rate_limit.retry_after(account_bucket, rate_limit.LOGIN_FAILURE_LIMIT,
                                  rate_limit.LOGIN_FAILURE_WINDOW)
    if not wait:
        wait = rate_limit.retry_after('login-fail', rate_limit.LOGIN_TOTAL_FAILURE_LIMIT,
                                      rate_limit.LOGIN_FAILURE_WINDOW)
    if not wait:
        wait = rate_limit.retry_after('login-all', rate_limit.LOGIN_ATTEMPT_LIMIT,
                                      rate_limit.LOGIN_ATTEMPT_WINDOW)
    if wait:
        return rate_limit.too_many_requests(wait)
    rate_limit.record('login-all', rate_limit.LOGIN_ATTEMPT_WINDOW)

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        if user and request_data.get('password') == user.password:
            rate_limit.reset(account_bucket)
            rate_limit.reset('login-fail')
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # One indistinguishable answer for "no such user" and "wrong password". The two
        # used to be phrased differently, which made the endpoint an account oracle:
        # you could confirm a username without ever guessing its password.
        rate_limit.record(account_bucket, rate_limit.LOGIN_FAILURE_WINDOW)
        rate_limit.record('login-fail', rate_limit.LOGIN_FAILURE_WINDOW)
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
        # The path parameter carries no authority: a token is only good for the account
        # it was issued to.
        if username != resp['sub']:
            return Response(error_message_helper("You may only edit your own account."), 403,
                            mimetype="application/json")
        user = User.query.filter_by(username=resp['sub']).first()
        if not user:
            return Response(error_message_helper("Invalid token. Please log in again."), 401,
                            mimetype="application/json")
        email = str(request_data.get('email'))
        if len(email) <= MAX_EMAIL_LENGTH and EMAIL_RE.match(email):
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
        else:
            return Response(error_message_helper("Please Provide a valid email address."), 400,
                            mimetype="application/json")


def update_password(username):
    request_data = request.get_json()
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        # The account was resolved from the {username} path parameter, so any
        # authenticated user could overwrite any other account's password -- including
        # the administrator's -- and then log in as them. The path parameter is now
        # checked against the token subject and the write only ever touches that account.
        if username != resp['sub']:
            return Response(error_message_helper("You may only change your own password."), 403,
                            mimetype="application/json")
        if request_data.get('password'):
            user = User.query.filter_by(username=resp['sub']).first()
            if not user:
                return Response(error_message_helper("Invalid token. Please log in again."), 401,
                                mimetype="application/json")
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
