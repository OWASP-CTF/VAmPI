from pathlib import Path


def test_email_update_uses_bounded_validation():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def update_email"):source.index("def update_password")]
    assert "parseaddr" in section
    assert "len(email) > 254" in section
    assert "re.search" not in section
