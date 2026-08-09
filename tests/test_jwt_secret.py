from pathlib import Path


def test_jwt_secret_is_not_hardcoded():
    source = Path("config.py").read_text()
    assert "SECRET_KEY'] = 'random'" not in source
    assert "VAMPI_SECRET_KEY" in source
