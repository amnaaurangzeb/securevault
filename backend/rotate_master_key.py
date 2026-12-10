"""Re-wrap every data key with a new master key. STOP app.py first."""
import json, os, shutil
from pymongo import MongoClient
from vault import KEYS, seal, unseal

folder = os.path.dirname(os.path.abspath(__file__))
current, backup, pending = (os.path.join(folder, n) for n in ("keys.json", "keys.backup.json", "keys.new.json"))
if os.path.exists(pending):
    raise SystemExit("keys.new.json exists: an earlier rotation did not finish. Keep all key files.")
db = MongoClient("mongodb://localhost:27017").securevault
new_master = os.urandom(32)
changes = [(x["_id"], seal(new_master, unseal(KEYS["master"], x["wrapped_key"], x["id"]), x["id"]))
           for x in db.loans.find()]
shutil.copy(current, backup)
with open(pending, "w") as f:
    json.dump({k: (new_master if k == "master" else v).hex() for k, v in KEYS.items()}, f)
for _id, wrapped in changes:
    db.loans.update_one({"_id": _id}, {"$set": {"wrapped_key": wrapped}})
os.replace(pending, current)
print("Rotated", len(changes), "data keys")
