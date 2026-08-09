import re
import threading
import time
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


# --- Login rate limiting / lockout (Challenge 8: Lack of Resources & Rate Limiting) ---
# Three independent in-memory sliding-window counters, all keyed off the client IP so a
# locked-out attacker can't lock out anyone else:
#   1. _failed_login_attempts, keyed by (IP, attempted username) - stops password-guessing
#      against one specific account.
#   2. _ip_failed_attempts, keyed by IP alone - stops the same attacker from sidestepping
#      counter 1 by trying a different username on every request (credential spraying /
#      username enumeration by brute force). Without this, an attacker who never reuses a
#      username sees no lockout at all, no matter how many requests they send.
#   3. _ip_login_attempts, keyed by IP alone and incremented on every attempt regardless of
#      outcome - bounds hammering the endpoint at all, since flooding it with *correct*
#      credentials repeatedly is still a resource-exhaustion / DoS vector that counters 1
#      and 2 (which only count failures) never see.
# A lock guards the shared dicts; the dev server here is single-threaded, but a WSGI
# deployment need not be.
_rate_limit_lock = threading.Lock()
_failed_login_attempts = {}
_ip_failed_attempts = {}
_ip_login_attempts = {}

LOGIN_MAX_ATTEMPTS = 5
LOGIN_LOCKOUT_SECONDS = 60

IP_FAILURE_MAX_ATTEMPTS = 20
IP_FAILURE_LOCKOUT_SECONDS = 60

IP_TOTAL_MAX_ATTEMPTS = 60
IP_TOTAL_LOCKOUT_SECONDS = 60


def _client_ip():
    return request.remote_addr or "unknown"


def _login_rate_limit_key(attempted_username):
    return "{}:{}".format(_client_ip(), attempted_username)


def _lockout_remaining(store, key, max_attempts, window_seconds):
    """Returns seconds remaining in an active lockout for key in store, or 0 if not locked out."""
    with _rate_limit_lock:
        entry = store.get(key)
        if not entry:
            return 0
        count, window_start = entry
        elapsed = time.time() - window_start
        if elapsed >= window_seconds:
            # window has expired, forget the old attempts
            store.pop(key, None)
            return 0
        if count >= max_attempts:
            return max(1, int(window_seconds - elapsed))
        return 0


def _register_attempt(store, key, window_seconds):
    with _rate_limit_lock:
        now = time.time()
        entry = store.get(key)
        if not entry or (now - entry[1]) >= window_seconds:
            store[key] = [1, now]
        else:
            entry[0] += 1


def _clear_attempts(store, key):
    with _rate_limit_lock:
        store.pop(key, None)


def get_all_users():
    return_value = jsonify({'users': User.get_all_users()})
    return return_value


def debug():
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    requester = User.query.filter_by(username=resp['sub']).first()
    if not requester or not requester.admin:
        return Response(error_message_helper("Only Admins may access debug data!"), 403, mimetype="application/json")
    return_value = jsonify({'users': User.get_all_users_debug()})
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


def register_user():
    request_data = request.get_json()
    # check if user already exists
    user = User.query.filter_by(username=request_data.get('username')).first()
    if not user:
        try:
            # validate the data are in the correct form
            jsonschema.validate(request_data, register_user_schema)
            # Privilege level is never taken from client input: newly self-registered
            # accounts are always created as non-admin, no matter what extra fields
            # (e.g. "admin") the caller stuffs into the request body.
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
    request_data = request.get_json()

    client_ip = _client_ip()
    rl_key = _login_rate_limit_key((request_data or {}).get('username'))

    # Check all three throttles; any one of them being tripped blocks the request. This
    # closes two gaps a single (IP, username) counter leaves open: spraying a different
    # username on every request, and hammering the endpoint with credentials that are
    # simply correct every time.
    lockout_remaining = (
        _lockout_remaining(_failed_login_attempts, rl_key, LOGIN_MAX_ATTEMPTS, LOGIN_LOCKOUT_SECONDS)
        or _lockout_remaining(_ip_failed_attempts, client_ip, IP_FAILURE_MAX_ATTEMPTS, IP_FAILURE_LOCKOUT_SECONDS)
        or _lockout_remaining(_ip_login_attempts, client_ip, IP_TOTAL_MAX_ATTEMPTS, IP_TOTAL_LOCKOUT_SECONDS)
    )
    if lockout_remaining:
        response = Response(
            error_message_helper("Too many failed login attempts. Please try again later."),
            429, mimetype="application/json")
        response.headers['Retry-After'] = str(lockout_remaining)
        return response

    # Counted regardless of outcome, including successes: unlimited successful logins are
    # still a way to hammer the endpoint.
    _register_attempt(_ip_login_attempts, client_ip, IP_TOTAL_LOCKOUT_SECONDS)

    try:
        # validate the data are in the correct form
        jsonschema.validate(request_data, login_user_schema)
        # fetching user data if the user exists
        user = User.query.filter_by(username=request_data.get('username')).first()
        if user and request_data.get('password') == user.password:
            _clear_attempts(_failed_login_attempts, rl_key)
            auth_token = user.encode_auth_token(user.username)
            responseObject = {
                'status': 'success',
                'message': 'Successfully logged in.',
                'auth_token': auth_token
            }
            return Response(json.dumps(responseObject), 200, mimetype="application/json")
        _register_attempt(_failed_login_attempts, rl_key, LOGIN_LOCKOUT_SECONDS)
        _register_attempt(_ip_failed_attempts, client_ip, IP_FAILURE_LOCKOUT_SECONDS)
        # Always return a single, generic failure message regardless of whether the
        # username exists or the password was wrong, so a caller cannot use the
        # response to enumerate valid usernames or confirm passwords via an oracle.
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
        if vuln:  # Regex DoS - fixed: the previous pattern nested two unbounded
            # quantifiers over overlapping character classes (`([-.\w]*[0-9a-zA-Z])*`),
            # which is classic catastrophic-backtracking territory. Below, every
            # repetition is capped to a small bound, so even a pathological, very
            # long input can only ever produce a bounded (not exponential) amount
            # of backtracking work. A hard length cap is added as well, since no
            # regex-only fix can be relied on to stay cheap for unbounded input.
            email_input = str(request_data.get('email'))
            if len(email_input) > 254:
                match = None
            else:
                match = re.fullmatch(
                    r"[0-9a-zA-Z][0-9a-zA-Z._-]{0,63}@[0-9a-zA-Z]"
                    r"(?:[0-9a-zA-Z-]{0,61}[0-9a-zA-Z])?"
                    r"(?:\.[0-9a-zA-Z](?:[0-9a-zA-Z-]{0,61}[0-9a-zA-Z])?){1,8}",
                    email_input)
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
                if username != resp.get('sub'):
                    return Response(error_message_helper("You are not authorized to change the password of another user"),
                                    403, mimetype="application/json")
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
