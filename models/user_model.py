import datetime
import jwt
from sqlalchemy.orm import relationship
from config import db, vuln_app
from app import vuln, alive
from models.books_model import Book
from random import randrange, sample
from sqlalchemy.sql import text
from werkzeug.security import generate_password_hash, check_password_hash


# Computed exactly once, at import, so that a request which never reaches a real
# stored hash can still perform one equivalent key-derivation. Deriving it per
# request would cost a hash *and* a verify and so overshoot the path it is meant
# to match. The value is a throwaway: nothing authenticates against it.
_DUMMY_PASSWORD_HASH = generate_password_hash('vampi-dummy-password-never-a-credential')


class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True, unique=True, autoincrement=True)
    username = db.Column(db.String(128), unique=True, nullable=False)
    # Holds a salted password *hash*, never the credential itself. The column is
    # widened because a werkzeug hash string is far longer than a password.
    password = db.Column(db.String(256), nullable=False)
    email = db.Column(db.String(128), nullable=False)
    admin = db.Column(db.Boolean, nullable=False, default=False)

    books = relationship("Book", order_by=Book.id, back_populates="user")

    def __init__(self, username, password, email, admin=False):
        self.username = username
        self.email = email
        # Storing the cleartext password meant anyone with read access to the
        # database (or any endpoint that serialised it) recovered every user's
        # credential (CWE-256/CWE-916). Only ever persist a salted hash.
        self.set_password(password)
        self.admin = admin

    def set_password(self, password):
        if not isinstance(password, str):
            password = str(password)
        self.password = generate_password_hash(password)

    def check_password(self, password):
        if not self.password or not isinstance(password, str):
            return False
        return check_password_hash(self.password, password)

    @staticmethod
    def dummy_check_password(password):
        # Constant-work stand-in for check_password on the account-miss path.
        # Skipping the hash when no user row exists made an unknown username
        # answer in ~4ms against ~65ms for a real one, so response latency alone
        # revealed which accounts exist (CWE-208). This runs one genuine
        # check_password_hash against a fixed throwaway digest -- real work, not
        # a sleep -- and mirrors check_password's own guards so the two paths
        # short-circuit under exactly the same conditions. Always False.
        if not isinstance(password, str):
            return False
        check_password_hash(_DUMMY_PASSWORD_HASH, password)
        return False

    def __repr__(self):
        return f'{{"username": "{self.username}", "email": "{self.email}"}}'

    def encode_auth_token(self, user_id):
        try:
            payload = {
                'exp': datetime.datetime.utcnow() + datetime.timedelta(days=0, seconds=alive),
                'iat': datetime.datetime.utcnow(),
                'sub': user_id
            }
            return jwt.encode(
                payload,
                vuln_app.app.config.get('SECRET_KEY'),
                algorithm='HS256'
            )
        except Exception as e:
            return e

    @staticmethod
    def decode_auth_token(auth_token):
        try:
            payload = jwt.decode(auth_token, vuln_app.app.config.get('SECRET_KEY'), algorithms=["HS256"])
            return payload
        except jwt.ExpiredSignatureError:
            return {'error': 'Signature expired. Please log in again.'}
        except jwt.InvalidTokenError:
            return {'error': 'Invalid token. Please log in again.'}

    def json(self):
        return {'username': self.username, 'email': self.email}

    def json_debug(self):
        # Never serialise the credential itself. Returning the stored password
        # here leaked every account's secret through /users/v1/_debug (CWE-200).
        return {'username': self.username, 'email': self.email, 'admin': self.admin}

    @staticmethod
    def get_all_users():
        return [User.json(user) for user in User.query.all()]

    @staticmethod
    def get_all_users_debug():
        return [User.json_debug(user) for user in User.query.all()]

    @staticmethod
    def get_user(username):
        # Always use the parameterized ORM lookup. Interpolating `username`
        # into raw SQL allowed injection (CWE-89). `User.__repr__` renders the
        # same JSON shape the callers stringify, so responses are unchanged.
        return User.query.filter_by(username=username).first()

    @staticmethod
    def register_user(username, password, email, admin=False, book_suffix=None):
        new_user = User(username=username, password=password, email=email, admin=admin)
        randomint = str(randrange(100)) if book_suffix is None else str(book_suffix)
        new_user.books = [Book(book_title="bookTitle" + randomint, secret_content="secret for bookTitle" + randomint)]
        db.session.add(new_user)
        db.session.commit()

    @staticmethod
    def delete_user(username):
        done = User.query.filter_by(username=username).delete()
        db.session.commit()
        return done

    @staticmethod
    def init_db_users():
        # books.book_title is globally unique, so drawing each seed user's book
        # suffix independently from randrange(100) collided about 3% of the
        # time. A collision raised IntegrityError partway through seeding, so
        # /createdb answered 500 and left the database populated with only the
        # first user or two. Draw the three suffixes without replacement
        # instead; the generated titles keep the same "bookTitle<n>" shape.
        first, second, third = sample(range(100), 3)
        User.register_user("name1", "pass1", "mail1@mail.com", False, first)
        User.register_user("name2", "pass2", "mail2@mail.com", False, second)
        User.register_user("admin", "pass1", "admin@mail.com", True, third)
