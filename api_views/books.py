import jsonschema

from api_views.users import authenticated_user, error_message_helper
from config import db
from api_views.json_schemas import *
from flask import jsonify, Response, request, json
from models.user_model import User
from models.books_model import Book
from sqlalchemy.exc import IntegrityError
from app import vuln


def get_all_books():
    return_value = jsonify({'Books': Book.get_all_books()})
    return return_value


def add_new_book():
    request_data = request.get_json(silent=True)
    try:
        jsonschema.validate(request_data, add_book_schema)
    except jsonschema.exceptions.ValidationError:
        # A10: the bare `except` here also swallowed programming errors and
        # reported them as a malformed body.
        return Response(error_message_helper("Please provide a proper JSON body."), 400, mimetype="application/json")

    user, error = authenticated_user()
    if error:
        return error

    # check if user already has this book title
    book = Book.query.filter_by(user=user, book_title=request_data['book_title']).first()
    if book:
        return Response(error_message_helper("Book Already exists!"), 400, mimetype="application/json")

    newBook = Book(book_title=request_data['book_title'], secret_content=request_data['secret'],
                   user_id=user.id)
    db.session.add(newBook)
    try:
        db.session.commit()
    except IntegrityError:
        # A10: `book_title` is globally unique but the check above is per-user,
        # so any title another account already owns reached the database and
        # surfaced as a 500. Roll back so the session stays usable, and say the
        # same thing the per-user check says - which title belongs to whom is
        # not the caller's business (A01).
        db.session.rollback()
        return Response(error_message_helper("Book Already exists!"), 400, mimetype="application/json")
    responseObject = {
        'status': 'success',
        'message': 'Book has been added.'
    }
    return Response(json.dumps(responseObject), 200, mimetype="application/json")


def get_by_title(book_title):
    resp = token_validator(request.headers.get('Authorization'))
    if "error" in resp:
        return Response(error_message_helper(resp), 401, mimetype="application/json")
    else:
        if vuln:  # Broken Object Level Authorization
            book = Book.query.filter_by(book_title=str(book_title)).first()
            if book:
                responseObject = {
                    'book_title': book.book_title,
                    'secret': book.secret_content,
                    'owner': book.user.username
                }
                return Response(json.dumps(responseObject), 200, mimetype="application/json")
            else:
                return Response(error_message_helper("Book not found!"), 404, mimetype="application/json")
        else:
            user = User.query.filter_by(username=resp['sub']).first()
            book = Book.query.filter_by(user=user, book_title=str(book_title)).first()
            if book:
                responseObject = {
                    'book_title': book.book_title,
                    'secret': book.secret_content,
                    'owner': book.user.username
                }
                return Response(json.dumps(responseObject), 200, mimetype="application/json")
            else:
                return Response(error_message_helper("Book not found!"), 404, mimetype="application/json")