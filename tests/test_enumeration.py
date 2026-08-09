from pathlib import Path


def test_login_uses_generic_failure_for_unknown_users_and_passwords():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def login_user"):source.index("def token_validator")]
    assert "Password is not correct" not in section
    assert "Username does not exist" not in section
    assert "Username or Password Incorrect!" in section
