"""/api/auth/* - login, logout, session info, password change."""
from flask import Blueprint, current_app, jsonify, request, session

from ..database import get_db
from ..errors import bad_request, unauthorized
from ..services import audit
from ..services.accounts import public
from ..utils import now_iso
from .passwords import hash_password, validate_password, verify_password
from .security import (check_login_allowed, current_user, ensure_csrf_token, login_required, register_failure,
                       reset_failures, start_session)

bp = Blueprint("auth", __name__, url_prefix="/api/auth")
_DUMMY = {}


def _dummy_hash():
    """Hash used to burn equal time when the username does not exist (prevents user enumeration by timing)."""
    method = current_app.config["PASSWORD_HASH_METHOD"]
    if method not in _DUMMY:
        _DUMMY[method] = hash_password("not-a-real-password", method)
    return _DUMMY[method]


def _json():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise bad_request("A JSON object body is required")
    return data


@bp.get("/csrf")
def csrf():
    return jsonify({"csrf_token": ensure_csrf_token()})


@bp.post("/login")
def login():
    data = _json()
    username, password = data.get("username"), data.get("password")
    errors = {}
    if not isinstance(username, str) or not username.strip():
        errors["username"] = "Required"
    if not isinstance(password, str) or not password:
        errors["password"] = "Required"
    if errors:
        raise bad_request("Username and password are required", errors)
    username = username.strip()[:64]
    ip = request.remote_addr or "?"
    check_login_allowed(ip, username)
    db = get_db()
    row = db.one("SELECT * FROM analysts WHERE username = ?", (username.lower(),))
    ok = bool(row and row["active"] and verify_password(row["password_hash"], password))
    if not row or not row["active"]:
        verify_password(_dummy_hash(), password)
    if not ok:
        register_failure(ip, username)
        audit.log(db, {"username": username, "role": None}, "auth.login_failed", "analyst", username, None, ip)
        raise unauthorized("Invalid username or password", "invalid_credentials")
    reset_failures(ip, username)
    start_session(row)
    db.run("UPDATE analysts SET last_login = ? WHERE id = ?", (now_iso(), row["id"]))
    db.commit()
    audit.log(db, row, "auth.login", "analyst", row["username"], None, ip)
    return jsonify({"user": public(row), "csrf_token": session["csrf"]})


@bp.post("/logout")
def logout():
    user = current_user()
    if user:
        audit.log(get_db(), user, "auth.logout", "analyst", user["username"], None, request.remote_addr)
    session.clear()
    return jsonify({"ok": True})


@bp.get("/session")
def session_info():
    """Always 200: lets the SPA check for an existing session without a 401 in the browser console."""
    user = current_user()
    if not user:
        return jsonify({"authenticated": False, "user": None})
    return jsonify({"authenticated": True, "user": public(user), "csrf_token": ensure_csrf_token(),
                    "idle_timeout_seconds": current_app.config["SESSION_IDLE_TIMEOUT"]})


@bp.get("/me")
@login_required
def me():
    return jsonify({"user": public(current_user()), "csrf_token": ensure_csrf_token(),
                    "idle_timeout_seconds": current_app.config["SESSION_IDLE_TIMEOUT"]})


@bp.post("/change-password")
@login_required
def change_password():
    data, user = _json(), current_user()
    if not verify_password(user["password_hash"], data.get("current_password") or ""):
        raise bad_request("Current password is incorrect", {"current_password": "Incorrect"})
    new = data.get("new_password")
    validate_password(new, user["username"])
    if new == data.get("current_password"):
        raise bad_request("Choose a different password", {"new_password": "Must differ from the current password"})
    db = get_db()
    db.run("UPDATE analysts SET password_hash = ? WHERE id = ?",
           (hash_password(new, current_app.config["PASSWORD_HASH_METHOD"]), user["id"]))
    db.commit()
    audit.log(db, user, "auth.password_change", "analyst", user["username"], None, request.remote_addr)
    start_session(user)
    return jsonify({"ok": True, "csrf_token": session["csrf"]})
