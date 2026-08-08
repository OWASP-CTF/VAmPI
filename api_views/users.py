import re
import jsonschema

from config import db, vuln_app, security_log
from api_views.json_schemas import *
from api_views.rate_limit import is_exhausted, record_event, too_many_requests
from flask import jsonify, Response, request, json
from models.user_model import User
from sqlalchemy.exc import IntegrityError
from app import vuln

# A07: registration answers the same way whether or not the username was taken.
# The wording is conditional on purpose - the previous unconditional
# "Successfully registered" told a caller whose username already existed to go
# and log in with a password that had never been stored.
REGISTRATION_ACCEPTED = {
    'status': 'success',
    'message': 'If the username was available the account has been created. Try logging in.'
}


def log_safe(value):
    # A09: usernames reach the log straight from the request body, and the
    # schema permits newlines. Unescaped, an anonymous caller could append a
    # forged `login_success username=admin` line to the audit trail. json.dumps
    # quotes the value and escapes the newlines.
    return json.dumps(str(value))


def validation_message(exc):
    # A04: never echo the submitted value. `exc.message` quotes the instance,
    # so a too-long password came back to the caller in the 400 body. The
    # `required` and `additionalProperties` messages name only properties, so
    # they stay as-is - they are the useful ones.
    if exc.validator in ('required', 'additionalProperties'):
        return exc.message
    if exc.path:
        return "Invalid value for '{}'.".format(exc.path[0])
    return "Please provide a proper JSON body."


def error_message_helper(msg):
    # A05: this used to concatenate the message into a JSON string literal, so a
    # message containing a double quote - a jsonschema error echoing user input,
    # for instance - could inject arbitrary JSON into the response.
    if isinstance(msg, dict):
        msg = msg.get('error', 'An error occurred')
    return json.dumps({"status": "fail", "message": msg})


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    # A01/A04: this dumped every account's plaintext password and admin flag to
    # anonymous callers. It is now an admin-only view and never returns
    # credentials of any kind.
    user, error = authenticated_user()
    if error:
        return error
    if not user.admin:
        security_log.warning('authz_denied user=%s action=users_debug', log_safe(user.username))
        return Response(error_message_helper("Only Admins may access this endpoint!"), 403,
                        mimetype="application/json")
    return Response(json.dumps({'users': User.get_all_users_admin()}), 200, mimetype="application/json")


def me():
    user, error = authenticated_user()
    if error:
        return error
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
    # A05: a single parameterised lookup. The old code called the injectable
    # raw-SQL helper twice per request and returned `str(user)`, which built its
    # JSON by interpolation.
    user = User.get_user(username)
    if user:
        return Response(json.dumps(user.json()), 200, mimetype="application/json")
    return Response(error_message_helper("User not found"), 404, mimetype="application/json")


def register_user():
    request_data = request.get_json(silent=True)
    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, register_user_schema)
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(validation_message(exc)), 400, mimetype="application/json")

    # Charged only once the body is known to be well formed, so a malformed
    # flood cannot spend a legitimate client's budget.
    if is_exhausted('register'):
        return too_many_requests('register')
    record_event('register')

    username = request_data['username']
    # A01: `admin` is never taken from the request body. The vulnerable build
    # honoured it verbatim, so any registrant could make themselves an admin -
    # and the schema now rejects the field outright.
    if User.query.filter_by(username=username).first():
        security_log.info('register_rejected reason=duplicate username=%s', log_safe(username))
        return Response(json.dumps(REGISTRATION_ACCEPTED), 200, mimetype="application/json")

    user = User(username=username, password=request_data['password'], email=request_data['email'])
    db.session.add(user)
    try:
        db.session.commit()
    except IntegrityError:
        # A10: `username` is unique, so two concurrent registrations of the same
        # name both clear the check above and one loses at the database. Roll
        # back to keep the session usable and answer exactly as the duplicate
        # branch does.
        db.session.rollback()
        security_log.info('register_rejected reason=duplicate_race username=%s', log_safe(username))
        return Response(json.dumps(REGISTRATION_ACCEPTED), 200, mimetype="application/json")
    security_log.info('register_success username=%s', log_safe(username))
    return Response(json.dumps(REGISTRATION_ACCEPTED), 200, mimetype="application/json")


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
        if vuln:  # Password Enumeration
            if user and request_data.get('password') != user.password:
                return Response(error_message_helper("Password is not correct for the given username."), 200,
                                mimetype="application/json")
            elif not user:  # User enumeration
                return Response(error_message_helper("Username does not exist"), 200, mimetype="application/json")
        else:
            if (user and request_data.get('password') != user.password) or (not user):
                return Response(error_message_helper("Username or Password Incorrect!"), 200,
                                mimetype="application/json")
    except jsonschema.exceptions.ValidationError as exc:
        return Response(error_message_helper(exc.message), 400, mimetype="application/json")
    except:
        return Response(error_message_helper("An error occurred!"), 200, mimetype="application/json")


def token_validator(auth_header):
    if not auth_header:
        return {'error': 'Invalid token. Please log in again.'}
    parts = auth_header.split()
    # A07: the scheme was never checked - `auth_header.split(" ")[1]` accepted
    # any `<anything> <token>` header.
    if len(parts) != 2 or parts[0].lower() != 'bearer':
        return {'error': 'Invalid token. Please log in again.'}
    payload = User.decode_auth_token(parts[1])
    if not payload or not payload.get('sub'):
        return {'error': 'Invalid token. Please log in again.'}
    return payload


def authenticated_user():
    '''
     Resolve the caller into a User row.

     Returns (user, None) on success, or (None, Response) with the 401 to send.
     A10: every handler used to do `User.query...first()` and dereference the
     result, so a valid token for a since-deleted account raised AttributeError
     and became a 500.
    '''
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return None, Response(error_message_helper(resp), 401, mimetype="application/json")
    user = User.query.filter_by(username=resp['sub']).first()
    if user is None:
        security_log.info('token_rejected reason=unknown_subject')
        return None, Response(error_message_helper("Invalid token. Please log in again."), 401,
                              mimetype="application/json")
    return user, None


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
        if vuln:  # Regex DoS
            match = re.search(
                r"^([0-9a-zA-Z]([-.\w]*[0-9a-zA-Z])*@{1}([0-9a-zA-Z][-\w]*[0-9a-zA-Z]\.)+[a-zA-Z]{2,9})$",
                str(request_data.get('email')))
            if match:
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
        else:
            regex = '^[a-z0-9]+[\._]?[a-z0-9]+[@]\w+[.]\w{2,3}$'
            if (re.search(regex, request_data.get('email'))):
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
            if vuln:  # Unauthorized update of password of another user
                user = User.query.filter_by(username=username).first()
                if user:
                    user.password = request_data.get('password')
                    db.session.commit()
                else:
                    return Response(error_message_helper("User Not Found"), 400, mimetype="application/json")
            else:
                user = User.query.filter_by(username=resp['sub']).first()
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
