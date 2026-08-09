from pathlib import Path


def test_book_lookup_is_scoped_to_authenticated_owner():
    source = Path("api_views/books.py").read_text()
    section = source[source.index("def get_by_title"):]
    assert "Book.query.filter_by(user=user" in section
    assert "if vuln:  # Broken Object Level Authorization" not in section
