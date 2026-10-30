"""Session security, CSRF protection, RBAC decorators and login throttling."""
import hmac
import secrets
import threading
import time
from functools import wraps

from flask import current_app, g, request, session

from ..database import get_db
from ..errors import ApiError, forbidden, too_many, unauthorized

_lock = threading.Lock()
_failures = {}          # key -> [unix timestamps of recent failed logins]


# ---- current user ---------------------------------------------------------------------------------
def current_user():
    if "user" not in g:
        uid = session.get("uid")
        g.user = get_db().one("SELECT * FROM analysts WHERE id = ? AND active = 1", (uid,)) if uid else None
    return g.user


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not current_user():
            raise unauthorized()
        return fn(*args, **kwargs)
    return wrapper


def role_required(*roles):
    def deco(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                raise unauthorized()
            if user["role"] not in roles:
                raise forbidden("This action requires the " + " or ".join(roles) + " role")
            return fn(*args, **kwargs)
        return wrapper
    return deco


# ---- sessions --------------------------------------------------------------------------------------
def start_session(user):
    """New session id on every login / password change (prevents session fixation)."""
    session.clear()
    session.permanent = True
    session["uid"] = user["id"]
    session["csrf"] = secrets.token_urlsafe(32)
    session["last_seen"] = int(time.time())
    g.user = user


def enforce_idle_timeout():
    if not session.get("uid"):
        return
    idle = time.time() - session.get("last_seen", 0)
    if idle > current_app.config["SESSION_IDLE_TIMEOUT"]:
        session.clear()
        g.user = None
        raise unauthorized("Your session expired due to inactivity. Please sign in again.", "session_expired")
    session["last_seen"] = int(time.time())


# ---- CSRF (synchronizer token kept in the signed session, sent as X-CSRF-Token) -------------------
def ensure_csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]


def check_csrf():
    expected = session.get("csrf")
    sent = request.headers.get("X-CSRF-Token", "")
    if not expected or not sent or not hmac.compare_digest(str(expected), str(sent)):
        raise ApiError(403, "csrf_failed", "Missing or invalid CSRF token")


# ---- login throttling ---------------------------------------------------------------------------
def _prune(key, now, window):
    recent = [t for t in _failures.get(key, []) if now - t < window]
    _failures[key] = recent
    return recent


def check_login_allowed(ip, username):
    cfg, now = current_app.config, time.time()
    window, limit = cfg["LOGIN_WINDOW_SECONDS"], cfg["LOGIN_MAX_ATTEMPTS"]
    with _lock:
        for key, cap in ((f"{ip}|{username.lower()}", limit), (f"{ip}|*", limit * 4)):
            recent = _prune(key, now, window)
            if len(recent) >= cap:
                raise too_many("Too many failed sign-in attempts. Try again later.", window - (now - recent[0]))


def register_failure(ip, username):
    now = time.time()
    with _lock:
        for key in (f"{ip}|{username.lower()}", f"{ip}|*"):
            _failures.setdefault(key, []).append(now)


def reset_failures(ip, username):
    with _lock:
        _failures.pop(f"{ip}|{username.lower()}", None)


def clear_all_failures():           # used by tests
    with _lock:
        _failures.clear()
