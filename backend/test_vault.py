from test_auth import client, login  # noqa: F401
import mongomock
from app import create_app, ph
from vault import verify_chain


def test_full_loan_flow():
    db = mongomock.MongoClient().db
    for role in ("customer", "officer", "auditor"):
        db.users.insert_one({"username": role, "password_hash": ph.hash("Test-pass-123"),
                             "role": role, "session_version": 1})
    app = create_app(db)
    app.config.update(SESSION_COOKIE_SECURE=False)

    def as_user(name):
        c = app.test_client()
        c.post("/api/login", json={"username": name, "password": "Test-pass-123"})
        return c

    r = as_user("customer").post("/api/loans", json={"cnic": "1234512345671", "amount": 5000, "purpose": "Shop"})
    assert r.status_code == 201
    assert "1234512345671" not in str(db.loans.find_one())
    officer = as_user("officer")
    loan_id = officer.get("/api/loans").json[0]["id"]
    assert officer.post(f"/api/loans/{loan_id}/decision", json={"status": "approved"}).status_code == 200
    auditor = as_user("auditor")
    row = auditor.get("/api/loans").json[0]
    assert row["signature_ok"] and row["cnic"] == "*********5671"
    assert verify_chain(db)["ok"]
    db.loans.update_one({}, {"$set": {"amount": 900000}})
    assert not auditor.get("/api/loans").json[0]["signature_ok"]
    db.audit.update_one({"seq": 2}, {"$set": {"actor": "x"}})
    assert verify_chain(db) == {"ok": False, "message": "Tampering detected at entry 2"}
