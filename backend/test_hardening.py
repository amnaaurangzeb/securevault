import mongomock, pytest
import vault
from app import create_app, ph
from policy import check
from vault import verify_chain, write_checkpoint


def test_password_policy():
    assert check("amna", "password123") and check("amna", "short1A!") and check("amna", "amnaAmna123!")
    assert check("amna", "alllowercaseletters") and check("amna", "Tr0ub4dor&3x9") is None


@pytest.fixture
def world(tmp_path, monkeypatch):
    monkeypatch.setattr(vault, "CP_PATH", str(tmp_path / "cp.jsonl"))
    db = mongomock.MongoClient().db
    for role in ("customer", "officer"):
        db.users.insert_one({"username": role, "password_hash": ph.hash("Test-pass-123"),
                             "role": role, "session_version": 1})
    app = create_app(db)
    app.config.update(SESSION_COOKIE_SECURE=False)

    def as_user(name):
        c = app.test_client()
        c.post("/api/login", json={"username": name, "password": "Test-pass-123"})
        return c
    return db, as_user


def test_duplicate_cnic_and_velocity(world):
    db, as_user = world
    c = as_user("customer")
    apply = lambda cnic: c.post("/api/loans", json={"cnic": cnic, "amount": 5000, "purpose": "Shop"}).status_code
    assert apply("1111111111111") == 201
    assert apply("1111111111111") == 409
    assert apply("2222222222222") == 201 and apply("3333333333333") == 201
    assert apply("4444444444444") == 429


def test_checkpoint_catches_deleted_entries(world):
    db, as_user = world
    as_user("customer").post("/api/loans", json={"cnic": "1111111111111", "amount": 5000, "purpose": "Shop"})
    write_checkpoint(db)
    assert verify_chain(db)["ok"]
    db.audit.delete_one({"seq": db.audit.count_documents({})})
    assert "does not match" in verify_chain(db)["message"]
