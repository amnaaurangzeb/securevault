import mongomock
import pytest
from app import create_app, ph


@pytest.fixture
def client():
    db = mongomock.MongoClient().db
    db.users.insert_one({"username": "officer1", "password_hash": ph.hash("Test-pass-123"),
                         "role": "officer", "session_version": 1})
    app = create_app(db)
    app.config.update(TESTING=True, SESSION_COOKIE_SECURE=False)
    return app.test_client()


def login(c, password="Test-pass-123"):
    return c.post("/api/login", json={"username": "officer1", "password": password})


def test_login_and_me(client):
    assert login(client).status_code == 200
    assert client.get("/api/me").json["role"] == "officer"


def test_wrong_password_and_lockout(client):
    for _ in range(5):
        assert login(client, "wrong").status_code == 401
    assert login(client).status_code == 401  # locked even with correct password


def test_injection_rejected(client):
    r = client.post("/api/login", json={"username": {"$ne": None}, "password": "x"})
    assert r.status_code == 400


def test_role_check(client):
    login(client)
    assert client.get("/api/auditor/ping").status_code == 403


def test_tampered_cookie(client):
    login(client)
    value = client.get_cookie("session").value
    client.set_cookie("session", "x" + value[1:])
    assert client.get("/api/me").status_code == 401


def test_old_cookie_dead_after_logout(client):
    login(client)
    old = client.get_cookie("session").value
    client.post("/api/logout")
    client.set_cookie("session", old)
    assert client.get("/api/me").status_code == 401
