from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


def test_search_books():
    r = client.get("/books", params={"q": "Python"})
    assert r.status_code == 200
    assert any("Python" in b["title"] for b in r.json())


def test_search_books_sql_injection_is_treated_as_text():
    # Before the fix, this returned every book (the quote broke out of the SQL string).
    r = client.get("/books", params={"q": "' OR '1'='1"})
    assert r.status_code == 200
    assert r.json() == []


def test_search_books_union_injection_does_not_leak_tables():
    r = client.get("/books", params={"q": "' UNION SELECT 1, name, sql FROM sqlite_master --"})
    assert r.status_code == 200
    assert r.json() == []


def test_get_book():
    r = client.get("/books/1")
    assert r.status_code == 200
    assert "title" in r.json()


def test_add_and_list_reviews():
    client.post("/reviews", json={"book_id": 1, "text": "Great read"})
    r = client.get("/reviews/1")
    assert r.status_code == 200
    assert "Great read" in r.json()
