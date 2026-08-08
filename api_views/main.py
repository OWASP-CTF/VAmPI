from flask import Response

from config import security_log
from models.user_model import *
from app import vuln

def populate_db():
    '''
     Deliberately left unauthenticated: the CTF scorer seeds the database with
     `GET /createdb` before it can obtain any credentials, so requiring a token
     here would break the boot sequence. A09 at least makes the reset auditable.
    '''
    security_log.warning('database_reset endpoint=/createdb')
    db.drop_all()
    db.create_all()
    User.init_db_users()
    response_text = '{ "message": "Database populated." }'
    response = Response(response_text, 200, mimetype='application/json')
    return response

def basic():
    response_text = '{ "message": "VAmPI the Vulnerable API", "help": "VAmPI is a vulnerable on purpose API. It was ' \
                    'created in order to evaluate the efficiency of third party tools in identifying vulnerabilities ' \
                    'in APIs but it can also be used in learning/teaching purposes.", "vulnerable":' + "{}".format(vuln) + "}"
    response = Response(response_text, 200, mimetype='application/json')
    return response
