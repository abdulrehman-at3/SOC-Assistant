"""SOCAssist login accounts (analysts and admins). Password hashes never leave this module."""
import re

from ..authentication.passwords import DEFAULT_METHOD, hash_password, validate_password
from ..errors import bad_request, conflict, not_found
from ..models.constants import ROLES
from ..utils import now_iso

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{2,31}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,128}$")


def public(row):
    if not row:
        return None
    return {k: row[k] for k in ("id", "username", "full_name", "email", "role", "active", "last_login", "created_at")}


def _clean_profile(data, partial=False):
    errors, out = {}, {}
    if "full_name" in data or not partial:
        v = str(data.get("full_name") or "").strip()
        if not 2 <= len(v) <= 80:
            errors["full_name"] = "Between 2 and 80 characters"
        out["full_name"] = v
    if "email" in data or not partial:
        v = str(data.get("email") or "").strip()
        if v and not EMAIL_RE.match(v):
            errors["email"] = "Not a valid e-mail address"
        out["email"] = v or None
    if "role" in data or not partial:
        v = data.get("role", "analyst")
        if v not in ROLES:
            errors["role"] = "Use one of " + ", ".join(ROLES)
        out["role"] = v
    if errors:
        raise bad_request("Invalid account data", errors)
    return out


def create_analyst(db, data, hash_method=DEFAULT_METHOD):
    username = str(data.get("username") or "").strip().lower()
    if not USERNAME_RE.match(username):
        raise bad_request("Invalid account data", {"username": "3-32 chars: lowercase letters, digits, . _ -"})
    prof = _clean_profile(data)
    validate_password(data.get("password"), username)
    if db.one("SELECT id FROM analysts WHERE username = ?", (username,)):
        raise conflict("That username is already taken")
    cur = db.run("INSERT INTO analysts (username, full_name, email, password_hash, role, active, created_at) "
                 "VALUES (?, ?, ?, ?, ?, 1, ?)",
                 (username, prof["full_name"], prof["email"], hash_password(data["password"], hash_method),
                  prof["role"], now_iso()))
    db.commit()
    return public(db.one("SELECT * FROM analysts WHERE id = ?", (cur.lastrowid,)))


def update_analyst(db, analyst_id, data, actor, hash_method=DEFAULT_METHOD):
    row = db.one("SELECT * FROM analysts WHERE id = ?", (analyst_id,))
    if not row:
        raise not_found("Analyst")
    prof = _clean_profile(data, partial=True)
    sets, params = [], []
    for k, v in prof.items():
        sets.append(f"{k} = ?")  # column names come from the fixed whitelist in _clean_profile
        params.append(v)
    if "active" in data:
        active = 1 if data["active"] else 0
        if not active and (row["id"] == actor["id"]):
            raise conflict("You cannot deactivate your own account")
        sets.append("active = ?")
        params.append(active)
    if prof.get("role") == "analyst" and row["role"] == "admin" and row["id"] == actor["id"]:
        raise conflict("You cannot remove your own admin role")
    if data.get("password"):
        validate_password(data["password"], row["username"])
        sets.append("password_hash = ?")
        params.append(hash_password(data["password"], hash_method))
    if not sets:
        raise bad_request("Nothing to update")
    # never leave the system without an active admin
    new_role = prof.get("role", row["role"])
    new_active = data.get("active", row["active"])
    if row["role"] == "admin" and (new_role != "admin" or not new_active):
        others = db.val("SELECT COUNT(*) FROM analysts WHERE role = 'admin' AND active = 1 AND id != ?", (row["id"],), 0)
        if others == 0:
            raise conflict("At least one active admin is required")
    db.run(f"UPDATE analysts SET {', '.join(sets)} WHERE id = ?", params + [analyst_id])
    db.commit()
    return public(db.one("SELECT * FROM analysts WHERE id = ?", (analyst_id,)))
