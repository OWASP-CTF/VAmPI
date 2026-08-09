from pathlib import Path


def test_username_lookup_uses_orm_filtering():
    source = Path("models/user_model.py").read_text()
    assert "f\"SELECT * FROM users WHERE username" not in source
    assert "User.query.filter_by(username=username).first()" in source
