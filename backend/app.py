import os
import secrets
from datetime import datetime, timedelta, timezone
from functools import wraps

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from flask import Flask, g, jsonify, request, session
from pymongo import MongoClient

import risk
from policy import check as password_problem, classify as password_strength
from vault import log, register_routes

ph = PasswordHasher()  # Argon2id by default
MAX_FAILS, LOCK_MINUTES = 5, 15
DEVICE_COOKIE, DEVICE_MAX_AGE = "svdid", 365 * 24 * 3600


def create_app(db=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "1") == "1",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    if db is None:
        db = MongoClient(os.environ.get("MONGO_URI", "mongodb://localhost:27017")).securevault
    dummy_hash = ph.hash("dummy-password")

    def login_required(*roles):
        def wrap(fn):
            @wraps(fn)
            def inner(*args, **kwargs):
                user = db.users.find_one({"username": session.get("user")})
                if not user or session.get("version") != user["session_version"]:
                    return jsonify(error="Please log in"), 401
                sess = db.sessions.find_one({"sid": session.get("sid"), "revoked": False})
                if not sess:
                    return jsonify(error="Please log in"), 401
                db.sessions.update_one({"sid": sess["sid"]},
                                       {"$set": {"last_seen": datetime.now(timezone.utc).isoformat()}})
                if roles and user["role"] not in roles:
                    log(db, user["username"], "unauthorized access", request.path, severity="high")
                    return jsonify(error="Not allowed"), 403
                g.user = user
                return fn(*args, **kwargs)
            return inner
        return wrap

    allowed = {"http://localhost:5173", "http://127.0.0.1:5173"}

    @app.before_request
    def csrf_check():
        origin = request.headers.get("Origin")
        if request.method == "POST" and origin and origin not in allowed:
            return jsonify(error="Cross-site request blocked"), 403

    @app.post("/api/login")
    def login():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return jsonify(error="JSON required"), 400
        username, password = data.get("username"), data.get("password")
        # type check blocks NoSQL injection such as {"$ne": null}
        if not isinstance(username, str) or not isinstance(password, str):
            return jsonify(error="Invalid input"), 400

        now = datetime.now(timezone.utc)
        user = db.users.find_one({"username": username})
        if user and user.get("locked_until", 0) > now.timestamp():
            return jsonify(error="Invalid login or account locked"), 401
        try:
            ph.verify(user["password_hash"] if user else dummy_hash, password)
            ok = user is not None
        except VerifyMismatchError:
            ok = False

        # Risk score: an unrecognized device cookie plus recent failures raises
        # the bar. The device cookie is only ever a signal, never proof on its own.
        device = request.cookies.get(DEVICE_COOKIE)
        unknown_device = not (user and device and device in user.get("known_devices", []))
        risk_points = risk.score(unknown_device, user.get("fails", 0) if user else 0)
        risk_level = risk.level(risk_points)
        if ok and risk_level != risk.LOW:
            log(db, username, f"login risk {risk_level} ({risk_points})",
                severity="high" if risk_level == risk.HIGH else "medium")

        if ok and risk_level == risk.HIGH and not user.get("totp_secret"):
            log(db, username, "high-risk login blocked: no MFA enrolled", severity="high")
            return jsonify(error="This login needs additional verification. Contact an administrator."), 403

        if ok and user.get("totp_secret"):  # second factor, each code usable once
            otp = data.get("otp")
            ok = (isinstance(otp, str) and otp != user.get("last_otp")
                  and pyotp.TOTP(user["totp_secret"]).verify(otp, valid_window=1))
            if ok:
                db.users.update_one({"username": username}, {"$set": {"last_otp": otp}})

        if not ok:
            if user:
                fails = user.get("fails", 0) + 1
                change = {"fails": fails}
                if fails >= MAX_FAILS:
                    change = {"fails": 0, "locked_until": now.timestamp() + LOCK_MINUTES * 60}
                db.users.update_one({"username": username}, {"$set": change})
            log(db, username[:30], "login failed")
            return jsonify(error="Invalid login or account locked"), 401

        sid, handle = secrets.token_hex(16), secrets.token_hex(4)
        db.sessions.insert_one({"sid": sid, "handle": handle, "username": username,
                                "created": now.isoformat(), "last_seen": now.isoformat(),
                                "ip": request.remote_addr or "", "device_known": not unknown_device,
                                "revoked": False})
        devices = (user.get("known_devices", []) + ([device] if device else []))[-5:]
        db.users.update_one({"username": username}, {"$set": {"fails": 0, "known_devices": devices}})
        log(db, username, "login success")
        session.clear()  # fresh session after authentication
        session.permanent = True
        session["user"] = username
        session["version"] = user["session_version"]
        session["sid"] = sid
        resp = jsonify(username=username, role=user["role"])
        if not device:
            device = secrets.token_hex(16)
            resp.set_cookie(DEVICE_COOKIE, device, max_age=DEVICE_MAX_AGE, httponly=True,
                            samesite="Strict", secure=app.config["SESSION_COOKIE_SECURE"])
            db.users.update_one({"username": username}, {"$addToSet": {"known_devices": device}})
        return resp

    @app.post("/api/logout")
    @login_required()
    def logout():
        # bumping the version makes any copied old cookie useless; marking this
        # session revoked also removes it from the staff session list immediately
        db.users.update_one({"username": g.user["username"]}, {"$inc": {"session_version": 1}})
        db.sessions.update_one({"sid": session.get("sid")}, {"$set": {"revoked": True}})
        session.clear()
        return jsonify(message="Logged out")

    @app.post("/api/register")
    def register():
        d = request.get_json(silent=True) or {}
        name, password = d.get("username"), d.get("password")
        if not (isinstance(name, str) and name.isalnum() and 3 <= len(name) <= 30
                and isinstance(password, str)):
            return jsonify(error="Username must be 3-30 letters/numbers"), 400
        problem = password_problem(name, password)
        if problem:
            return jsonify(error=problem), 400
        if db.users.find_one({"username": name}):
            return jsonify(error="Username is taken"), 409
        label, crack_time = password_strength(password)
        db.users.insert_one({"username": name, "password_hash": ph.hash(password), "role": "customer",
                             "session_version": 1, "pw_strength": label, "pw_crack_time": crack_time})
        log(db, name, "account created")
        return jsonify(message="Account created. Please log in."), 201

    @app.get("/api/me")
    @login_required()
    def me():
        return jsonify(username=g.user["username"], role=g.user["role"])

    @app.get("/api/auditor/ping")
    @login_required("auditor")
    def auditor_ping():
        return jsonify(message="Auditor access OK")

    @app.get("/api/security/passwords")
    @login_required("officer", "auditor")
    def password_audit():
        """Only aggregate counts are shown, never which customer has which
        password strength -- that would be a privacy and security risk of its own."""
        rows = db.users.find({"role": "customer"}, {"_id": 0, "pw_strength": 1})
        counts = {"Low": 0, "Medium": 0, "Hard": 0}
        for r in rows:
            counts[r.get("pw_strength", "Medium")] = counts.get(r.get("pw_strength", "Medium"), 0) + 1
        log(db, g.user["username"], "viewed password strength audit")
        return jsonify(counts=counts)

    register_routes(app, db, login_required)
    return app


if __name__ == "__main__":
    create_app().run(port=5000)