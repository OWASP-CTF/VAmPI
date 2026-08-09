from pathlib import Path


def test_debug_endpoint_does_not_return_debug_user_records():
    source = Path("api_views/users.py").read_text()
    section = source[source.index("def debug"):source.index("def me")]
    assert "get_all_users_debug" not in section
    assert "User.get_all_users()" in section
