"""Audit log: who did what, when (spec section 40/41). Details are stored as JSON, never secrets."""
import json

from ..utils import now_iso

SENSITIVE = {"password", "password_hash", "token", "csrf", "api_key"}


def _scrub(details):
    if isinstance(details, dict):
        return {k: ("***" if k.lower() in SENSITIVE else _scrub(v)) for k, v in details.items()}
    if isinstance(details, list):
        return [_scrub(v) for v in details]
    return details


def log(db, actor, action, target_type=None, target_id=None, details=None, ip=None):
    db.run("INSERT INTO audit_log (ts, actor, actor_role, action, target_type, target_id, details, ip_address) "
           "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
           (now_iso(), (actor or {}).get("username", "system"), (actor or {}).get("role"), action, target_type,
            None if target_id is None else str(target_id),
            json.dumps(_scrub(details), default=str)[:4000] if details is not None else None, ip))
    db.commit()
