from pathlib import Path


def test_password_change_uses_authenticated_subject():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def update_password"):source.index("def delete_user")]
    assert "User.query.filter_by(username=resp['sub'])" in section
    assert "if vuln:  # Unauthorized update" not in section
