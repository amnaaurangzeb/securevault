import mongomock
from app import create_app, ph
from policy import classify


def test_classify_buckets():
    assert classify("password123")[0] == "Low"
    assert classify("amnaamna1")[0] == "Medium"
    assert classify("xK9#mP2$qL7vR4!z")[0] == "Hard"


def test_audit_restricted_to_staff():
    db = mongomock.MongoClient().db
    for role in ("customer", "officer"):
        db.users.insert_one({"username": role, "password_hash": ph.hash("Test-pass-123"),
                             "role": role, "session_version": 1, "pw_strength": "Medium", "pw_crack_time": "x"})
    app = create_app(db)
    app.config.update(SESSION_COOKIE_SECURE=False)

    def as_user(name):
        c = app.test_client()
        c.post("/api/login", json={"username": name, "password": "Test-pass-123"})
        return c

    assert as_user("customer").get("/api/security/passwords").status_code == 403
    r = as_user("officer").get("/api/security/passwords")
    assert r.status_code == 200 and "counts" in r.json