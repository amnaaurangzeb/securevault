"""Turn on MFA for one account: python enable_mfa.py officer1"""
import sys
import pyotp
from pymongo import MongoClient

db = MongoClient("mongodb://localhost:27017").securevault
name = sys.argv[1]
secret = pyotp.random_base32()
if not db.users.update_one({"username": name}, {"$set": {"totp_secret": secret}}).matched_count:
    raise SystemExit("No such user")
print("In Google Authenticator choose 'Enter a setup key' (time based).")
print("Account:", name, "\nKey:", secret, "\nKeep this key private; do not screenshot it.")
