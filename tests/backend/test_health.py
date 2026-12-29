"""Prompt 2: the backend starts and answers."""


def test_health_endpoint(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_docs_page_available(client):
    assert client.get("/docs").status_code == 200
