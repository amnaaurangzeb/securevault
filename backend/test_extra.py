import mongomock, pyotp
from app import create_app, ph
from seed_demo import seed
from vault import verify_chain, view


def test_mfa_and_csrf():
    db, secret = mongomock.MongoClient().db, pyotp.random_base32()
    db.users.insert_one({"username": "officer1", "password_hash": ph.hash("Test-pass-123"),
                         "role": "officer", "session_version": 1, "totp_secret": secret})
    c = create_app(db).test_client()
    body = {"username": "officer1", "password": "Test-pass-123"}
    assert c.post("/api/login", json=body).status_code == 401
    body["otp"] = pyotp.TOTP(secret).now()
    assert c.post("/api/login", json=body).status_code == 200
    assert c.post("/api/login", json=body).status_code == 401  # replay
    assert c.post("/api/login", json=body, headers={"Origin": "http://evil.example"}).status_code == 403


def test_seed():
    db = mongomock.MongoClient().db
    assert seed(db, "Test-pass-123", count=5) == 5
    assert seed(db, "Test-pass-123", count=5) == 0
    assert verify_chain(db)["ok"]
    assert all(view(x)["signature_ok"] is not False for x in db.loans.find())
