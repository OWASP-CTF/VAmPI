from pathlib import Path


def test_registration_does_not_honor_client_admin_field():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def register_user"):source.index("def login_user")]
    assert "admin=False" in section
    assert "request_data['admin']" not in section
