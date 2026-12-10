"""Loans, envelope encryption, signed decisions, dual approval, the hash-chained
audit log, and session records. IDOR protection lives in loan_detail/loans below:
every route that reads a specific loan checks ownership, not just the role."""
import base64, hashlib, hmac, json, os, threading, uuid
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from flask import g, jsonify, request

DUAL_APPROVAL_THRESHOLD = 100_000  # PKR; loans at/above this need two different officers
lock = threading.Lock()


def load_keys():
    """Keys live in a local file, never in MongoDB. Never share or commit it."""
    path = os.path.join(os.path.dirname(__file__), "keys.json")
    stored = {}
    if os.path.exists(path):
        with open(path) as f:
            stored = json.load(f)
    missing = [n for n in ("master", "audit", "sign", "fp", "internal") if n not in stored]
    if missing:
        stored.update({n: os.urandom(32).hex() for n in missing})
        with open(path, "w") as f:
            json.dump(stored, f)
    return {k: bytes.fromhex(v) for k, v in stored.items()}


KEYS = load_keys()
signer = Ed25519PrivateKey.from_private_bytes(KEYS["sign"])
CP_PATH = os.path.join(os.path.dirname(__file__), "checkpoints.jsonl")  # outside MongoDB


def canon(data):
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


def seal(key, data, aad):
    nonce = os.urandom(12)
    return base64.b64encode(nonce + AESGCM(key).encrypt(nonce, data, aad.encode())).decode()


def unseal(key, blob, aad):
    raw = base64.b64decode(blob)
    return AESGCM(key).decrypt(raw[:12], raw[12:], aad.encode())


def digest(entry):
    return hashlib.sha256(canon(entry)).hexdigest()


def mac(value):
    return hmac.new(KEYS["audit"], value.encode(), hashlib.sha256).hexdigest()


def log(db, actor, action, target="", severity="info"):
    """Every security-relevant event goes through here: failed logins, unauthorized
    access, loan decisions, session revokes, and events the ARP watcher reports."""
    with lock:
        last = db.audit.find_one(sort=[("seq", -1)])
        entry = {"seq": last["seq"] + 1 if last else 1, "time": datetime.now(timezone.utc).isoformat(),
                 "actor": actor, "action": action, "target": target, "severity": severity,
                 "prev": last["hash"] if last else "0" * 64}
        h = digest(entry)
        db.audit.insert_one({**entry, "hash": h, "mac": mac(h)})


def verify_chain(db):
    prev, seq, hashes = "0" * 64, 1, {}
    for e in db.audit.find({}, {"_id": 0}).sort("seq", 1):
        h, m = e.pop("hash"), e.pop("mac")
        if e["seq"] != seq or e["prev"] != prev or digest(e) != h or not hmac.compare_digest(mac(h), m):
            return {"ok": False, "message": f"Tampering detected at entry {seq}"}
        hashes[seq] = h
        prev, seq = h, seq + 1
    count, problem = check_checkpoints(hashes)
    if problem:
        return {"ok": False, "message": problem}
    return {"ok": True, "message": f"Chain intact: {seq - 1} entries, {count} signed checkpoints verified"}


def write_checkpoint(db):
    last = db.audit.find_one(sort=[("seq", -1)])
    if last:
        cp = {"seq": last["seq"], "hash": last["hash"], "time": datetime.now(timezone.utc).isoformat()}
        with open(CP_PATH, "a") as f:
            f.write(json.dumps({**cp, "sig": signer.sign(canon(cp)).hex()}) + "\n")


def check_checkpoints(hashes):
    if not os.path.exists(CP_PATH):
        return 0, None
    n = 0
    with open(CP_PATH) as f:
        for line in f:
            cp = json.loads(line)
            sig = cp.pop("sig")
            try:
                signer.public_key().verify(bytes.fromhex(sig), canon(cp))
            except InvalidSignature:
                return n, "Checkpoint file was altered"
            if hashes.get(cp["seq"]) != cp["hash"]:
                return n, f"Checkpoint at entry {cp['seq']} does not match: entries were changed or deleted"
            n += 1
    return n, None


def fingerprint(cnic):
    """Keyed hash of a CNIC: finds duplicates without decrypting anything."""
    return hmac.new(KEYS["fp"], cnic.encode(), hashlib.sha256).hexdigest()


SIGNED_FIELDS = ("id", "customer", "amount", "purpose", "status", "officer",
                 "first_officer", "second_officer", "decided_at")


def signed_part(loan):
    return canon({k: loan[k] for k in SIGNED_FIELDS if k in loan})


def signature_ok(loan):
    try:
        signer.public_key().verify(bytes.fromhex(loan["signature"]), signed_part(loan))
        return True
    except (InvalidSignature, KeyError, ValueError):
        return False


def view(loan):
    data_key = unseal(KEYS["master"], loan["wrapped_key"], loan["id"])
    cnic = unseal(data_key, loan["cnic_encrypted"], loan["id"]).decode()
    out = {k: loan.get(k) for k in ("id", "customer", "amount", "purpose", "status",
                                     "officer", "first_officer", "second_officer")}
    out["cnic"] = "*********" + cnic[-4:]  # masked by the server
    out["stored_as"] = loan["cnic_encrypted"][:28] + "..."
    decided = loan["status"] not in ("pending", "pending_second_approval")
    out["signature_ok"] = signature_ok(loan) if decided else None
    return out


def customer_view(loan):
    full = view(loan)
    return {k: full[k] for k in ("id", "amount", "purpose", "status", "cnic")}


def register_routes(app, db, login_required):
    db.sessions.create_index("handle", unique=True)
    db.sessions.create_index("sid")

    @app.post("/api/loans")
    @login_required("customer")
    def apply():
        d = request.get_json(silent=True) or {}
        cnic, amount, purpose = d.get("cnic"), d.get("amount"), d.get("purpose")
        if not (isinstance(cnic, str) and cnic.isascii() and cnic.isdigit() and len(cnic) == 13
                and type(amount) is int and 1000 <= amount <= 1000000
                and isinstance(purpose, str) and 3 <= len(purpose) <= 200):
            return jsonify(error="Use a 13-digit CNIC, amount 1000-1000000 and a purpose"), 400
        fp = fingerprint(cnic)
        now = datetime.now(timezone.utc)
        if db.loans.find_one({"cnic_fp": fp, "status": {"$nin": ["rejected"]}}):
            log(db, g.user["username"], "duplicate CNIC blocked", severity="medium")
            return jsonify(error="An active application already exists for this CNIC"), 409
        from datetime import timedelta
        recent = db.loans.count_documents({"customer": g.user["username"],
                                           "created_at": {"$gt": (now - timedelta(hours=24)).isoformat()}})
        if recent >= 3:
            log(db, g.user["username"], "velocity limit hit", severity="medium")
            return jsonify(error="Too many applications in 24 hours"), 429
        loan_id, data_key = uuid.uuid4().hex[:10], AESGCM.generate_key(256)
        db.loans.insert_one({
            "id": loan_id, "customer": g.user["username"], "amount": amount, "purpose": purpose,
            "status": "pending", "cnic_fp": fp, "created_at": now.isoformat(),
            "cnic_encrypted": seal(data_key, cnic.encode(), loan_id),
            "wrapped_key": seal(KEYS["master"], data_key, loan_id)})
        log(db, g.user["username"], "loan applied", loan_id)
        return jsonify(message="Application sent"), 201

    @app.get("/api/loans")
    @login_required("customer", "officer", "auditor")
    def loans():
        query = {"customer": g.user["username"]} if g.user["role"] == "customer" else {}
        if g.user["role"] != "customer":
            log(db, g.user["username"], "viewed loan records")
        rows = db.loans.find(query)
        if g.user["role"] == "customer":
            return jsonify([customer_view(x) for x in rows])
        return jsonify([view(x) for x in rows])

    @app.get("/api/loans/<loan_id>")
    @login_required("customer", "officer", "auditor")
    def loan_detail(loan_id):
        """IDOR protection: ownership is checked here, not assumed from the role.
        A customer asking for someone else's loan gets 404, the same answer as a
        loan that doesn't exist, so the response can't be used to probe IDs."""
        loan = db.loans.find_one({"id": loan_id})
        is_owner = loan and g.user["role"] == "customer" and loan["customer"] == g.user["username"]
        if not loan or (g.user["role"] == "customer" and not is_owner):
            if loan:
                log(db, g.user["username"], "unauthorized loan access attempt", loan_id, severity="high")
            return jsonify(error="Not found"), 404
        if g.user["role"] != "customer":
            log(db, g.user["username"], "viewed loan record", loan_id)
        return jsonify(customer_view(loan) if is_owner else view(loan))

    @app.post("/api/loans/<loan_id>/decision")
    @login_required("officer")
    def decide(loan_id):
        status = (request.get_json(silent=True) or {}).get("status")
        loan = db.loans.find_one({"id": loan_id})
        if status not in ("approved", "rejected") or not loan \
                or loan["status"] not in ("pending", "pending_second_approval"):
            return jsonify(error="Cannot decide this loan"), 400
        now = datetime.now(timezone.utc).isoformat()

        if loan["status"] == "pending_second_approval":
            if status != "approved":
                return jsonify(error="A high-value loan already has one approval; it can only be finalized"), 400
            if loan.get("first_officer") == g.user["username"]:
                log(db, g.user["username"], "blocked: same officer tried second approval", loan_id, severity="high")
                return jsonify(error="Second approval must come from a different officer"), 409
            change = {"status": "approved", "second_officer": g.user["username"], "decided_at": now}
            change["signature"] = signer.sign(signed_part({**loan, **change})).hex()
            done = db.loans.update_one({"id": loan_id, "status": "pending_second_approval"}, {"$set": change})
            if not done.modified_count:
                return jsonify(error="Already decided"), 409
            log(db, g.user["username"], "loan approved (second signature)", loan_id)
            write_checkpoint(db)
            return jsonify(message="Loan approved with two officers' sign-off")

        if status == "approved" and loan["amount"] >= DUAL_APPROVAL_THRESHOLD:
            change = {"status": "pending_second_approval", "first_officer": g.user["username"],
                      "first_approved_at": now}
            done = db.loans.update_one({"id": loan_id, "status": "pending"}, {"$set": change})
            if not done.modified_count:
                return jsonify(error="Already decided"), 409
            log(db, g.user["username"], "loan first approval (awaiting second officer)", loan_id)
            return jsonify(message=f"Loans of {DUAL_APPROVAL_THRESHOLD}+ need a second officer to finalize")

        change = {"status": status, "officer": g.user["username"], "decided_at": now}
        change["signature"] = signer.sign(signed_part({**loan, **change})).hex()
        done = db.loans.update_one({"id": loan_id, "status": "pending"}, {"$set": change})
        if not done.modified_count:
            return jsonify(error="Already decided"), 409
        log(db, g.user["username"], "loan " + status, loan_id)
        write_checkpoint(db)
        return jsonify(message="Loan " + status)

    @app.get("/api/audit")
    @login_required("auditor")
    def audit():
        rows = list(db.audit.find({}, {"_id": 0, "mac": 0}).sort("seq", -1).limit(50))
        return jsonify(entries=rows, check=verify_chain(db))

    @app.post("/api/internal/security-events")
    def internal_event():
        """For trusted internal tools only (e.g. the ARP watcher), not the browser.
        A simple shared-token check -- good enough for a lab demo, but in a real
        system this would also need a timestamp/nonce to stop replay."""
        token = request.headers.get("X-Internal-Token", "")
        if not hmac.compare_digest(token, KEYS["internal"].hex()):
            return jsonify(error="Unauthorized"), 401
        d = request.get_json(silent=True) or {}
        kind, detail = d.get("type"), str(d.get("detail", ""))[:200]
        if not isinstance(kind, str) or not kind:
            return jsonify(error="Bad event"), 400
        log(db, "network-monitor", kind, detail, severity="high")
        return jsonify(message="recorded"), 201

    @app.get("/api/security/sessions")
    @login_required("officer", "auditor")
    def list_sessions():
        rows = list(db.sessions.find({"revoked": False}, {"_id": 0, "sid": 0}))
        return jsonify(rows)

    @app.post("/api/security/sessions/<handle>/revoke")
    @login_required("officer", "auditor")
    def revoke_session(handle):
        done = db.sessions.update_one({"handle": handle, "revoked": False}, {"$set": {"revoked": True}})
        if not done.modified_count:
            return jsonify(error="Not found or already revoked"), 404
        log(db, g.user["username"], "session revoked by staff", handle, severity="medium")
        return jsonify(message="Session revoked")