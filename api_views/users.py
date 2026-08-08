import re
import jsonschema
import jwt

from config import db, vuln_app
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User
from app import vuln

# --- Challenge-8-Regex-DoS --------------------------------------------------
# The previous email pattern nested unbounded quantifiers, which made it
# vulnerable to catastrophic backtracking.  The pattern below is linear: every
# repetition is either bounded or anchored by a literal separator that cannot
# appear inside the repeated character class.  A hard length cap is applied
# before the pattern is ever evaluated.
EMAIL_MAX_LENGTH = 254
EMAIL_REGEX = re.compile(
    r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*"
    r"@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def is_valid_email(candidate):
    if not isinstance(candidate, str):
        return False
    if not candidate or len(candidate) > EMAIL_MAX_LENGTH:
        return False
    if candidate.count('@') != 1:
        return False
    return EMAIL_REGEX.match(candidate) is not None


def error_message_helper(msg):
    if isinstance(msg, dict):
        return '{ "status": "fail", "message": "' + msg['error'] + '"}'
    else:
        return '{ "status": "fail", "message": "' + msg + '"}'


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


# Challenge-1-Excessive-Data-Exposure: the /users/v1/_debug endpoint dumped
# every user record, passwords included.  A debug view has no place in a
# production API, so the route has been removed from the OpenAPI contract and
# the handler deleted.  Nothing serves user credentials any more.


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
    request_data = request.get_json()
    if not isinstance(request_data, dict):
        return Response(error_message_helper("Please provide a proper JSON body."), 400,
                        mimetype="application/json")
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # Challenge-4-Mass-Assignment: privilege related properties are
            # server controlled.  Any client supplied 'admin' value is ignored
            # so registration can never grant administrative rights.
            user = User(username=request_data['username'], password=request_data['password'],
                        email=request_data['email'], admin=False)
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
        # Challenge-2-User-And-Pass-Enumeration: registering an already taken
        # username must not confirm that the account exists.
        return Response(error_message_helper("Unable to register with the details provided."), 200,
                        mimetype="application/json")


def login_user():
    request_data = request.get_json()

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        if user and request_data.get('password') == user.password:
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        # Challenge-2-User-And-Pass-Enumeration: an unknown username and a bad
        # password produce the exact same generic response, so the API cannot
        # be used to confirm which accounts exist.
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
        return Response(error_message_helper("Please provide a proper JSON body."), 400,
                        mimetype="application/json")
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    # A user may only change their own email address.
    if username != resp.get('sub'):
        return Response(error_message_helper("You may only update your own account."), 403,
                        mimetype="application/json")
    user = User.query.filter_by(username=resp['sub']).first()
    if not user:
        return Response(error_message_helper("User Not Found"), 400, mimetype="application/json")
    # Challenge-8-Regex-DoS: bounded length check plus a linear time pattern.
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
    # Challenge-6-Unauthorized-Password-Change: the target account is taken
    # from the authenticated token, and a request for any other account is
    # rejected outright.  A user can never set another user's password.
    if username != resp.get('sub'):
        return Response(error_message_helper("You may only update your own password."), 403,
                        mimetype="application/json")
    if isinstance(request_data, dict) and request_data.get('password'):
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
            return Response(error_message_helper("Only Admins may delete users!"), 401,
                            mimetype="application/json")
