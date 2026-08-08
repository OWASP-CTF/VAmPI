import datetime
import json
import jwt
from sqlalchemy.orm import relationship
from werkzeug.security import check_password_hash, generate_password_hash
from config import db, vuln_app, security_log
from app import alive
from models.books_model import Book


class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True, unique=True, autoincrement=True)
    username = db.Column(db.String(128), unique=True, nullable=False)
    # A04: stores a one-way hash, never the password. Werkzeug's digests are
    # longer than the old String(128) allowed for.
    password = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(128), nullable=False)
    admin = db.Column(db.Boolean, nullable=False, default=False)

    books = relationship("Book", order_by=Book.id, back_populates="user")

    def __init__(self, username, password, email, admin=False):
        self.username = username
        self.email = email
        self.set_password(password)
        self.admin = admin

    def __repr__(self):
        # A05: this used to build the JSON by interpolation, so a username
        # containing a double quote could inject arbitrary fields into any
        # response that stringified a User.
        return json.dumps(self.json())

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        # A04: constant-time comparison against the stored hash, replacing the
        # old plaintext `==`.
        if not isinstance(password, str):
            return False
        return check_password_hash(self.password, password)

    def encode_auth_token(self, user_id):
        payload = {
            'exp': datetime.datetime.utcnow() + datetime.timedelta(days=0, seconds=alive),
            'iat': datetime.datetime.utcnow(),
            'sub': user_id
        }
        # A10: a failure here used to be swallowed and the exception object
        # returned, which then got serialised into the response as the token.
        # Letting it propagate turns it into a logged 500 instead.
        return jwt.encode(
            payload,
            vuln_app.app.config.get('SECRET_KEY'),
            algorithm='HS256'
        )

    @staticmethod
    def decode_auth_token(auth_token):
        '''
         Returns the token's claims, or None when the token is unusable.

         A07: connexion calls this as the `x-bearerInfoFunc` for `bearerAuth`
         and treats *any* truthy return as a successful authentication. The old
         `{'error': ...}` return value is truthy, so invalid and expired tokens
         passed the framework-level security check; only each handler's own
         re-validation stopped them. Returning None makes connexion reject them.
        '''
        try:
            return jwt.decode(auth_token, vuln_app.app.config.get('SECRET_KEY'), algorithms=["HS256"])
        except jwt.ExpiredSignatureError:
            security_log.info('token_rejected reason=expired')
            return None
        except jwt.InvalidTokenError:
            security_log.info('token_rejected reason=invalid')
            return None

    def json(self):
        return {'username': self.username, 'email': self.email}

    def json_admin(self):
        # A01/A04: the debug view used to hand out the plaintext password of
        # every account. Passwords are hashed now and still never returned.
        return {'username': self.username, 'email': self.email, 'admin': self.admin}

    @staticmethod
    def get_all_users():
        return [User.json(user) for user in User.query.all()]

    @staticmethod
    def get_all_users_admin():
        return [User.json_admin(user) for user in User.query.all()]

    @staticmethod
    def get_user(username):
        # A05: this used to interpolate `username` into a raw SQL string and
        # execute it, so `' OR 1=1--` dumped the table. The ORM parameterises
        # the comparison, and both paths now return a User object rather than
        # one path returning a hand-built JSON string.
        return User.query.filter_by(username=username).first()

    @staticmethod
    def register_user(username, password, email, admin=False):
        new_user = User(username=username, password=password, email=email, admin=admin)
        # `books.book_title` carries a GLOBAL unique constraint, but this used
        # to pick `"bookTitle" + randrange(100)` independently per user - so
        # roughly 3% of seeds collided, the commit raised IntegrityError, and
        # GET /createdb died part-way through leaving name2 and admin missing.
        # Deriving the title from the (already unique) username makes the seed
        # deterministic and collision-free.
        book_title = "bookTitle-" + username
        new_user.books = [Book(book_title=book_title, secret_content="secret for " + book_title)]
        db.session.add(new_user)
        db.session.commit()

    @staticmethod
    def delete_user(username):
        done = User.query.filter_by(username=username).delete()
        db.session.commit()
        return done

    @staticmethod
    def init_db_users():
        User.register_user("name1", "pass1", "mail1@mail.com", False)
        User.register_user("name2", "pass2", "mail2@mail.com", False)
        User.register_user("admin", "pass1", "admin@mail.com", True)
