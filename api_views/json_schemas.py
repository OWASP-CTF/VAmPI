register_user_schema = {
    "type": "object",
    "properties": {
        "username": {"type": "string"},
        "password": {"type": "string"},
        "email": {"type": "string"}
    },
    "required": ["username", "password", "email"]
}

login_user_schema = {
    "type": "object",
    "properties": {
        "username": {"type": "string"},
        "password": {"type": "string"}
    },
    "required": ["username", "password"]
}

update_email_schema = {
    "type": "object",
    "properties": {
        # Bounded at the RFC 5321 maximum. The email value is handed to a
        # regex whose cost grows with the square of the input length, so
        # leaving it unbounded let one request burn minutes of CPU
        # (CWE-1333). Validation runs before the regex, so this caps the
        # regex's input regardless of the pattern's own complexity.
        "email": {"type": "string", "maxLength": 254}
    },
    "required": ["email"]
}

add_book_schema = {
    "type": "object",
    "properties": {
        "book_title": {"type": "string"},
        "secret": {"type": "string"}
    },
    "required": ["book_title", "secret"]
}
