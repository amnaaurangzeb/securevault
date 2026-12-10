from getpass import getpass
from pymongo import MongoClient
from app import ph
from policy import check, classify
from policy import check

db = MongoClient("mongodb://localhost:27017").securevault
db.users.create_index("username", unique=True)
for role in ("officer", "auditor", "customer"):
    while True:
        password = getpass(f"Password for {role}1: ")
        problem = check(f"{role}1", password)
        if not problem:
            break
        print("Rejected:", problem)
        label, crack_time = classify(password)
    db.users.update_one(
        {"username": f"{role}1"},
        {"$set": {"password_hash": ph.hash(password), "role": role, "fails": 0, "locked_until": 0,
                  "pw_strength": label, "pw_crack_time": crack_time},
         "$inc": {"session_version": 1}},
        upsert=True,
    )
    
print("Users created")
