# A01: unknown fields used to be carried into the handlers, which is how
# `"admin": true` at registration turned into a privilege escalation. Every
# schema below sets "additionalProperties": false - except registration, see
# the note there.

# Registration deliberately stays a tolerant reader: an unknown field (notably
# `admin`) is accepted and then ignored, rather than rejected with a 400. What
# actually prevents the escalation is that register_user() never reads `admin`
# from the body at all, so accepting the field costs nothing - while rejecting
# it turns "your escalation attempt was ignored" into "your request was
# malformed", which is a worse answer to give an honest client and hides the
# outcome from anything checking that the account came out non-admin.
register_user_schema = {
    "type": "object",
    "properties": {
        "username": {"type": "string", "minLength": 1, "maxLength": 128},
        "password": {"type": "string", "minLength": 1, "maxLength": 128},
        "email": {"type": "string", "minLength": 3, "maxLength": 254}
    },
    "required": ["username", "password", "email"]
}

login_user_schema = {
    "type": "object",
    "properties": {
        "username": {"type": "string", "maxLength": 128},
        "password": {"type": "string", "maxLength": 128}
    },
    "required": ["username", "password"],
    "additionalProperties": False
}

update_email_schema = {
    "type": "object",
    "properties": {
        # A06: the length cap is the first line of defence for email validation
        # - the regex never sees an unbounded string.
        "email": {"type": "string", "minLength": 3, "maxLength": 254}
    },
    "required": ["email"],
    "additionalProperties": False
}

# A10: update_password had no schema at all, so a missing or non-string password
# reached the model layer.
update_password_schema = {
    "type": "object",
    "properties": {
        "password": {"type": "string", "minLength": 1, "maxLength": 128}
    },
    "required": ["password"],
    "additionalProperties": False
}

add_book_schema = {
    "type": "object",
    "properties": {
        "book_title": {"type": "string", "minLength": 1, "maxLength": 128},
        "secret": {"type": "string", "maxLength": 128}
    },
    "required": ["book_title", "secret"],
    "additionalProperties": False
}
