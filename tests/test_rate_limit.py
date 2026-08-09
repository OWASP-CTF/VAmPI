from pathlib import Path


def test_login_has_ip_rate_limit():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def login_user"):source.index("def token_validator")]
    assert "request.remote_addr" in section
    assert "_LOGIN_LIMIT" in section
    assert "429" in section
