"""Live demo: tamper with the audit log, show detection, then restore it."""
from pymongo import MongoClient
from vault import verify_chain, write_checkpoint

db = MongoClient("mongodb://localhost:27017").securevault
print("Start:           ", verify_chain(db)["message"])
write_checkpoint(db)

entry = db.audit.find_one({"seq": 2})
db.audit.update_one({"seq": 2}, {"$set": {"actor": "someone-else"}})
print("Edited entry 2:  ", verify_chain(db)["message"])
db.audit.replace_one({"_id": entry["_id"]}, entry)

last = db.audit.find_one(sort=[("seq", -1)])
db.audit.delete_one({"_id": last["_id"]})
print("Deleted last one:", verify_chain(db)["message"])
db.audit.insert_one(last)
print("Restored:        ", verify_chain(db)["message"])
