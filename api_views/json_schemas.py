# A01: every schema sets "additionalProperties": false. Unknown fields used to
# be carried into the handlers, which is how `"admin": true` at registration
# turned into a privilege escalation.

register_user_schema = {
    "type": "object",
    "properties": {
        "username": {"type": "string", "minLength": 1, "maxLength": 128},
        "password": {"type": "string", "minLength": 1, "maxLength": 128},
        "email": {"type": "string", "minLength": 3, "maxLength": 254}
    },
    "required": ["username", "password", "email"],
    "additionalProperties": False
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
