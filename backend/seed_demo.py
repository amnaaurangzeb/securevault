"""500 fake customers with encrypted loans, signed decisions and audit entries."""
import random, uuid
from datetime import datetime, timezone
from getpass import getpass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from pymongo import MongoClient

from app import ph
from policy import check, classify as password_strength
from vault import KEYS, fingerprint, log, seal, signed_part, signer


def seed(db, password, count=500):
    db.audit.create_index("seq", unique=True)
    purposes = ["Grocery shop stock", "Sewing machine", "Rickshaw repair", "Dairy animals", "School fees"]
    added = 0
    for i in range(1, count + 1):
        name = f"demo{i:03d}"
        if db.users.find_one({"username": name}):
            continue
        label, crack_time = password_strength(password)
        db.users.insert_one({"username": name, "password_hash": ph.hash(password), "role": "customer",
                             "session_version": 1, "pw_strength": label, "pw_crack_time": crack_time})
        loan_id, key = uuid.uuid4().hex[:10], AESGCM.generate_key(256)
        loan = {"id": loan_id, "customer": name, "amount": random.randrange(5000, 200001, 5000),
                "purpose": random.choice(purposes), "status": "pending",
                "cnic_fp": fingerprint(f"{9000000000000 + i}"), "created_at": datetime.now(timezone.utc).isoformat(),
                "cnic_encrypted": seal(key, f"{9000000000000 + i}".encode(), loan_id),
                "wrapped_key": seal(KEYS["master"], key, loan_id)}
        status = random.choice(["pending", "approved", "rejected"])
        if status != "pending":
            loan.update(status=status, officer="officer1", decided_at=datetime.now(timezone.utc).isoformat())
            loan["signature"] = signer.sign(signed_part(loan)).hex()
        db.loans.insert_one(loan)
        log(db, name, "demo loan seeded", loan_id)
        added += 1
        if added % 50 == 0:
            print(added, "added...")
    return added


if __name__ == "__main__":
    pw = getpass("One password for all demo customers (10+ chars, mixed): ")
    if check("demo", pw):
        raise SystemExit(check("demo", pw))
    print("Done:", seed(MongoClient("mongodb://localhost:27017").securevault, pw), "customers added")