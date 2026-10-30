"""Password policy + hashing (framework independent, shared by the API, seeder and CLI)."""
import re

from werkzeug.security import check_password_hash, generate_password_hash

from ..errors import bad_request

DEFAULT_METHOD = "pbkdf2:sha256:600000"


def validate_password(password, username=None):
    if not isinstance(password, str):
        raise bad_request("Password is required", {"password": "Required"})
    missing = []
    if len(password) < 10:
        missing.append("at least 10 characters")
    if len(password) > 128:
        missing.append("at most 128 characters")
    if not re.search(r"[a-z]", password):
        missing.append("a lowercase letter")
    if not re.search(r"[A-Z]", password):
        missing.append("an uppercase letter")
    if not re.search(r"\d", password):
        missing.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        missing.append("a symbol")
    if username and len(username) >= 3 and username.lower() in password.lower():
        missing.append("no part of the username")
    if missing:
        msg = "Password needs " + ", ".join(missing)
        raise bad_request(msg, {"password": msg})


def hash_password(password, method=DEFAULT_METHOD):
    return generate_password_hash(password, method=method)


def verify_password(stored_hash, password):
    try:
        return check_password_hash(stored_hash, password)
    except (ValueError, TypeError):
        return False
